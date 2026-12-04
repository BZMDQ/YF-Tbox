"""无线烧录文件预检。选择时固定已经校验的数据，供同一批工位使用。"""

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Optional

from d133_proxy_client import HardwarePackage, load_usb_file
from local_tcp_client import validate_w78_filename, validate_w78_hex
from pic24_hex import validate_pic24_hex


@dataclass(frozen=True)
class WirelessFirmware:
    kind: str
    path: Path
    target: str
    payload: object
    wire_name: bytes = b''
    extent: Optional[int] = None
    verify_target: bool = False
    version: str = ''
    has_eof_marker: bool = False

    @property
    def name(self):
        return self.path.name


def pick_wireless_firmware(path):
    path = Path(path).resolve()
    suffix = path.suffix.lower()
    if suffix in ('.cpio', '.d133cfg'):
        # 使用原有 USB 更新预检，保留同名签名和配置包校验。
        package = load_usb_file(path)
        if isinstance(package, HardwarePackage):
            return WirelessFirmware('d133cfg', path, 'D133', package)
        return WirelessFirmware('d133', path, 'D133', package, version=package.version)
    if suffix != '.hex':
        raise ValueError('请选择 Intel HEX、D133 CPIO 或 .d133cfg 屏幕配置包。')

    # 限制第一次读取的大小。额外一个字节留给部分工具追加的 DOS 文件终止符。
    if not 0 < path.stat().st_size <= 2 * 1024 * 1024 + 1:
        raise ValueError('HEX 文件为空或超出无线烧录范围。STM32 完整 HEX 请使用 ST-LINK。')
    with path.open('rb') as stream:
        stream.seek(-1, 2)
        has_eof_marker = stream.read(1) == b'\x1a'
    wire_name = validate_w78_filename(path)
    try:
        # 只有包含完整 CW1/CW2 配置字且通过验证的文件才识别为 PIC24。
        data = validate_pic24_hex(path)
    except (UnicodeError, ValueError) as pic24_error:
        if re.search(r'PIC[\s_-]*24|24FJ256DA210', path.stem, re.IGNORECASE):
            raise ValueError(f'PIC24 文件预检失败：{pic24_error}') from pic24_error
        try:
            # W78 预检限制地址在 64 KiB APROM 内，排除含 PIC24 高地址配置字的文件。
            data, extent = validate_w78_hex(path, include_extent=True)
        except (UnicodeError, ValueError) as w78_error:
            raise ValueError(
                '无法识别为 PIC24 或 W78 无线烧录文件。STM32 完整 HEX 请使用 ST-LINK。\n'
                f'PIC24：{pic24_error}\nW78：{w78_error}'
            ) from w78_error
        # 通用 HEX 没有芯片型号字段，范围匹配时仍须由操作员确认工位接的是 W78。
        return WirelessFirmware('w78', path, 'W78E516DDG', data, wire_name=wire_name,
                                extent=extent, verify_target=True, has_eof_marker=has_eof_marker)
    return WirelessFirmware('pic24', path, 'PIC24FJ256DA210', data, wire_name=wire_name,
                            has_eof_marker=has_eof_marker)
