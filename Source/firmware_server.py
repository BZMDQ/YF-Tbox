"""读取测机服务器文件库和产品绑定，下载后复用既有烧录预检。"""

import base64
from contextlib import closing
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory
from typing import Dict, Optional, Tuple
from urllib.parse import urlencode, urlsplit

from d133_ota_client import HARDWARE, PRODUCT
from d133_proxy_client import MAX_PACKAGE as D133_PACKAGE_LIMIT
from local_tcp_client import validate_package
from wireless_firmware import WirelessFirmware, pick_wireless_firmware


DEFAULT_PORT = 8770
TIMEOUT = 5
LOOKUP_LIMIT = 16 * 1024
CATALOG_LIMIT = 4 * 1024 * 1024
TARGET_LIMITS = {
    'w78': ('.hex', 512 * 1024),
    'pic24': ('.hex', 2 * 1024 * 1024),
    'd133': ('.cpio', D133_PACKAGE_LIMIT),
    'f750': ('.ota.bin', 0x500000),
}
FIRMWARE_ID = re.compile(r'[0-9a-f]{32}')
SHA256 = re.compile(r'[0-9a-fA-F]{64}')
DOMAIN_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
WINDOWS_DEVICE = re.compile(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]', re.I)
D133_METADATA = struct.Struct('<I32s32s32s32s')
SIGNATURE_SIZES = (256, 384, 512)


class FirmwareServerError(ValueError):
    """可直接在界面显示的测机服务器错误。"""


@dataclass(frozen=True)
class ServerItem:
    id: str
    name: str
    target: str
    version: str
    size: int
    sha256: str
    category_id: Optional[str] = None
    note: str = ''

    def __post_init__(self):
        if not isinstance(self.target, str) or self.target not in TARGET_LIMITS:
            raise FirmwareServerError('服务器返回了不支持的烧录目标。')
        extension, limit = TARGET_LIMITS[self.target]
        if (not isinstance(self.id, str) or not FIRMWARE_ID.fullmatch(self.id)
                or type(self.size) is not int or not 0 < self.size <= limit
                or not isinstance(self.sha256, str) or not SHA256.fullmatch(self.sha256)
                or not isinstance(self.version, str) or len(self.version) > 40
                or not isinstance(self.note, str) or len(self.note) > 500
                or (self.category_id is not None and (
                    not isinstance(self.category_id, str) or not FIRMWARE_ID.fullmatch(self.category_id)))):
            raise FirmwareServerError('服务器返回的固件信息无效。')
        if (not isinstance(self.name, str) or not self.name.lower().endswith(extension)
                or self.name != self.name.strip() or not self.name.isprintable()
                or any(char in self.name for char in '\\/:*?"<>|')
                or WINDOWS_DEVICE.fullmatch(self.name.split('.', 1)[0].rstrip(' '))):
            raise FirmwareServerError('服务器返回的固件文件名无效。')
        try:
            if len(self.name.encode('utf-8')) > 255:
                raise ValueError
        except ValueError as exc:
            raise FirmwareServerError('服务器返回的固件文件名无效。') from exc


@dataclass(frozen=True)
class ServerCatalog:
    items: Tuple[ServerItem, ...]
    categories: Dict[str, str]


@dataclass(frozen=True)
class PreparedServerFile:
    item: ServerItem
    wireless: Optional[WirelessFirmware] = None
    ota_data: Optional[bytes] = None


def normalize_server(value):
    """地址只包含 HTTP 主机和端口，端口省略时使用 8770。"""
    try:
        address = value.strip()
        if not address or any(char.isspace() or not char.isprintable() for char in address):
            raise ValueError
        if any(char in address for char in '\\@?#%'):
            raise ValueError
        parsed = urlsplit(address if '://' in address else 'http://' + address)
        if parsed.scheme != 'http' or parsed.path not in ('', '/') or not parsed.hostname:
            raise ValueError
        if not re.fullmatch(r'(?:\[[^\[\]]+\]|[^:\[\]]+)(?::[0-9]+)?', parsed.netloc):
            raise ValueError
        port = DEFAULT_PORT if parsed.port is None else parsed.port
        if not 1 <= port <= 65535:
            raise ValueError
        if parsed.netloc.startswith('['):
            host = f'[{ipaddress.IPv6Address(parsed.hostname).compressed}]'
        else:
            host = parsed.hostname.encode('idna').decode('ascii').lower()
            labels = host.rstrip('.').split('.')
            if len(host) > 254 or not all(DOMAIN_LABEL.fullmatch(label) for label in labels):
                raise ValueError
    except (AttributeError, ValueError, UnicodeError) as exc:
        raise FirmwareServerError('请填写测机服务器地址，例如 192.168.18.97:8770。') from exc
    return f'http://{host}:{port}'


def _connection(server):
    origin = urlsplit(normalize_server(server))
    # 直连所配置的服务器，避免系统代理代转本地烧录文件。
    return closing(http.client.HTTPConnection(origin.hostname, origin.port, timeout=TIMEOUT))


def _read_response(connection, path, limit, operation, *, size=None, missing=None):
    try:
        connection.request('GET', path)
        with connection.getresponse() as response:
            if response.status == 404 and missing:
                raise FirmwareServerError(missing)
            # 只接受完整响应，禁止重定向到其他主机。
            if response.status != 200:
                raise FirmwareServerError(f'{operation}失败（HTTP {response.status}）。')
            lengths = response.headers.get_all('Content-Length', [])
            if lengths:
                if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,10}', lengths[0].strip()):
                    raise FirmwareServerError('服务器返回的内容长度无效。')
                announced = int(lengths[0])
                if not 0 < announced <= limit or (size is not None and announced != size):
                    raise FirmwareServerError('服务器返回的内容长度不匹配。')
            data = response.read(limit + 1)
            if not 0 < len(data) <= limit or (size is not None and len(data) != size):
                raise FirmwareServerError('服务器返回的内容长度不匹配。')
            if lengths and len(data) != announced:
                raise FirmwareServerError('接收到的数据不完整。')
            return data
    except (OSError, http.client.HTTPException) as exc:
        raise FirmwareServerError(f'{operation}时无法连接测机服务器或连接已中断。') from exc


def _read_json(connection, path, limit, operation, *, missing=None):
    raw = _read_response(connection, path, limit, operation, missing=missing)
    try:
        result = json.loads(raw.decode('utf-8'))
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (ValueError, RecursionError) as exc:
        raise FirmwareServerError(f'{operation}时服务器返回了无效数据。') from exc


def _parse_item(entry):
    if not isinstance(entry, dict):
        raise FirmwareServerError('服务器返回的固件信息无效。')
    return ServerItem(entry.get('id'), entry.get('name'), entry.get('target'),
                      entry.get('version'), entry.get('size'), entry.get('sha256'),
                      entry.get('category_id'), entry.get('note', ''))


def list_firmware(server):
    """读取文件库快照，保留服务器定义的分类名称和文件顺序。"""
    with _connection(server) as connection:
        catalog = _read_json(connection, '/api/files', CATALOG_LIMIT, '读取服务器文件')
    entries = catalog.get('items')
    folders = catalog.get('categories')
    if not isinstance(entries, list) or not isinstance(folders, list):
        raise FirmwareServerError('服务器返回的文件目录无效。')
    categories = {}
    for folder in folders:
        identifier = folder.get('id') if isinstance(folder, dict) else None
        name = folder.get('name') if isinstance(folder, dict) else None
        if (not isinstance(identifier, str) or not FIRMWARE_ID.fullmatch(identifier)
                or identifier in categories
                or not isinstance(name, str) or not 0 < len(name) <= 32 or not name.isprintable()):
            raise FirmwareServerError('服务器返回的文件分类无效。')
        categories[identifier] = name
    items = tuple(_parse_item(entry) for entry in entries)
    if len({item.id for item in items}) != len(items):
        raise FirmwareServerError('服务器文件目录包含重复的文件标识。')
    return ServerCatalog(items, categories)


def _signature_from_lookup(value):
    try:
        if not isinstance(value, str) or len(value) > 684:
            raise ValueError
        signature = base64.b64decode(value, validate=True)
        if len(signature) not in SIGNATURE_SIZES:
            raise ValueError
    except ValueError as exc:
        raise FirmwareServerError('服务器没有提供有效的 D133 配套签名。') from exc
    return signature


def _download_d133_signature(connection, item):
    # 文件目录不包含签名，使用板端 BEGIN 接口并核对其元数据与已选条目。
    raw = _read_response(connection, '/board/v1/begin/d133/' + item.id,
                         D133_METADATA.size + max(SIGNATURE_SIZES), '下载 D133 签名')
    signature = raw[D133_METADATA.size:]
    if len(signature) not in SIGNATURE_SIZES:
        raise FirmwareServerError('服务器没有提供有效的 D133 配套签名。')
    size, digest, product, hardware, version = D133_METADATA.unpack_from(raw)
    if (size != item.size or digest.hex() != item.sha256.lower()
            or product.rstrip(b'\0') != PRODUCT.encode('ascii')
            or hardware.rstrip(b'\0') != HARDWARE.encode('ascii')
            or version.rstrip(b'\0').decode('ascii', errors='replace') != item.version):
        raise FirmwareServerError('D133 签名元数据与所选固件不一致，请刷新文件目录。')
    return signature


def _download(connection, item, signature=b''):
    data = _read_response(connection, f'/board/v1/file/{item.target}/{item.id}',
                          item.size, '下载固件', size=item.size)
    if hashlib.sha256(data).hexdigest() != item.sha256.lower():
        raise FirmwareServerError('下载的固件未通过 SHA-256 校验。')
    try:
        if item.target == 'f750':
            version = validate_package(data)
            if not version or version != item.version:
                raise ValueError('F750 升级包版本与服务器记录不一致。')
            return PreparedServerFile(item, ota_data=data)

        # 与本地选档共用预检。预检结果保留原始文件名和不可变数据。
        with TemporaryDirectory(prefix='research-firmware-') as directory:
            path = Path(directory) / item.name
            path.write_bytes(data)
            if signature:
                path.with_name(item.name + '.sig').write_bytes(signature)
            firmware = pick_wireless_firmware(path)
        if firmware.kind != item.target or (firmware.version and firmware.version != item.version):
            raise ValueError('下载的固件与服务器记录中的目标或版本不一致。')
        return PreparedServerFile(item, wireless=firmware)
    except (OSError, ValueError) as exc:
        raise FirmwareServerError(f'固件预检失败：{exc}') from exc


def download_firmware(server, item):
    """下载目录里选中的特定文件，并按该条目的快照校验。"""
    if not isinstance(item, ServerItem):
        raise FirmwareServerError('请先选择服务器文件。')
    with _connection(server) as connection:
        signature = _download_d133_signature(connection, item) if item.target == 'd133' else b''
        return _download(connection, item, signature)


def select_product(server, code):
    """产品码按完整内容查询，保留大小写及前导零。"""
    code = code.strip() if isinstance(code, str) else ''
    if not 0 < len(code) <= 128 or not code.isprintable():
        raise FirmwareServerError('请扫描有效的产品码（最长 128 字符）。')
    with _connection(server) as connection:
        result = _read_json(connection, '/api/products/lookup?' + urlencode({'code': code}),
                            LOOKUP_LIMIT, '查询产品', missing='未查到此产品码，请核对服务器的产品绑定。')
        entry = result.get('item')
        item = _parse_item(entry)
        signature = _signature_from_lookup(entry.get('signature')) if item.target == 'd133' else b''
        return _download(connection, item, signature)
