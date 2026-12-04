"""用隔离的 HTTP 回环服务验证服务器目录、扫码和固件预检。"""

import base64
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import struct
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit
from zlib import crc32

from firmware_server import FirmwareServerError, download_firmware, list_firmware, normalize_server, select_product
from test_d133_proxy import cpio


HEX = b':03000000020100FA\r\n:00000001FF\r\n'
FILE_ID = '0123456789abcdef' * 2
CATEGORY_ID = 'fedcba9876543210' * 2


def ota(version):
    app = struct.pack('<II', 0x2000FFF8, 0x20010001)
    assets = b'fixture'
    payload = app + assets
    header = struct.pack('<8s9I20s60s', b'F750OTA2', 2, 128, 128 + len(payload),
                         0x20010000, len(app), len(assets), crc32(app), crc32(assets),
                         crc32(payload), version.encode('ascii'), bytes(60))
    return header + struct.pack('<I', crc32(header)) + payload


class FirmwareServerTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.responses = {}
        self.file = {
            'id': FILE_ID, 'name': '产品演示.hex', 'target': 'w78', 'version': '',
            'size': len(HEX), 'sha256': sha256(HEX).hexdigest(),
            'category_id': CATEGORY_ID, 'note': '备注',
        }
        self.payload = HEX
        self.signature = b'S' * 256
        test = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self):
                parsed = urlsplit(self.path)
                test.requests.append((parsed.path, parse_qs(parsed.query)))
                status, data = test.respond(parsed.path)
                self.send_response(status)
                self.send_header('Content-Length', str(len(data)))
                if status != 200:
                    self.send_header('Connection', 'close')
                if status == 302:
                    self.send_header('Location', '/api/files')
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *_args):
                pass

        self.http = HTTPServer(('127.0.0.1', 0), Handler)
        self.listen = Thread(target=self.http.serve_forever, kwargs={'poll_interval': .01})
        self.listen.start()
        self.addCleanup(self.close_server)
        self.origin = f'127.0.0.1:{self.http.server_port}'

    def close_server(self):
        self.http.shutdown()
        self.listen.join()
        self.http.server_close()

    @staticmethod
    def json_bytes(obj):
        return json.dumps(obj, ensure_ascii=False).encode('utf-8')

    @property
    def file_route(self):
        return f"/board/v1/file/{self.file['target']}/{FILE_ID}"

    def respond(self, route):
        if route in self.responses:
            return self.responses[route]
        if route == '/api/files':
            categories = [{'id': CATEGORY_ID, 'name': '开发固件', 'target': self.file['target']}]
            return 200, self.json_bytes({'categories': categories, 'items': [self.file]})
        if route == '/api/products/lookup':
            item = {key: value for key, value in self.file.items() if key not in ('category_id', 'note')}
            if item['target'] == 'd133':
                item['signature'] = base64.b64encode(self.signature).decode('ascii')
            return 200, self.json_bytes({'item': item})
        if route == '/board/v1/begin/d133/' + FILE_ID:
            meta = struct.pack('<I32s32s32s32s', len(self.payload), sha256(self.payload).digest(),
                               b'D133CBS', b'D133CBV-QFN88-V1-2', self.file['version'].encode('ascii'))
            return 200, meta + self.signature
        if route == self.file_route:
            return 200, self.payload
        return 404, b'not found'

    def set_file(self, target, name, version, payload):
        self.payload = payload
        self.file.update(target=target, name=name, version=version, size=len(payload),
                         sha256=sha256(payload).hexdigest())

    def test_address_only_accepts_a_direct_http_origin(self):
        self.assertEqual(normalize_server('  EXAMPLE.local/ '), 'http://example.local:8770')
        self.assertEqual(normalize_server('[::1]:8080'), 'http://[::1]:8080')
        for invalid in ('https://host', 'http://host/page', 'http://u@host', 'http://host?',
                        'host:0', 'host:65536', 'host:', '[::1]extra', 'host\tname'):
            with self.subTest(address=invalid), self.assertRaises(FirmwareServerError):
                normalize_server(invalid)

    def test_browse_preserves_catalog_metadata_and_checked_hex_snapshot(self):
        catalog = list_firmware(self.origin)
        self.assertEqual(catalog.categories, {CATEGORY_ID: '开发固件'})
        item, = catalog.items
        self.assertEqual((item.category_id, item.note), (CATEGORY_ID, '备注'))
        prepared = download_firmware(self.origin, item)
        self.assertIs(prepared.item, item)
        self.assertEqual((prepared.wireless.name, prepared.wireless.payload), (self.file['name'], HEX))
        self.assertFalse(prepared.wireless.path.exists())
        self.assertIsNone(prepared.ota_data)

    def test_scan_preserves_product_code_exactly(self):
        prepared = select_product(self.origin, '  00Ab+C/%?汉字\r\n')
        self.assertEqual(prepared.wireless.kind, 'w78')
        self.assertEqual(self.requests, [
            ('/api/products/lookup', {'code': ['00Ab+C/%?汉字']}),
            (self.file_route, {}),
        ])
        for code in ('', 'a\0b', 'a' * 129):
            with self.subTest(code=code), self.assertRaisesRegex(FirmwareServerError, '有效的产品码'):
                select_product(self.origin, code)
        self.assertEqual(len(self.requests), 2)

    def test_f750_reads_version_and_crc_using_existing_ota_parser(self):
        payload = ota('1.5.7')
        self.set_file('f750', 'F750_系统.ota.bin', '1.5.7', payload)
        item, = list_firmware(self.origin).items
        self.assertEqual(download_firmware(self.origin, item).ota_data, payload)
        self.assertIsNone(select_product(self.origin, '005').wireless)
        with self.assertRaisesRegex(FirmwareServerError, '版本'):
            download_firmware(self.origin, replace(item, version='1.5.8'))
        damaged = payload[:-1] + bytes([payload[-1] ^ 1])
        self.set_file('f750', item.name, item.version, damaged)
        with self.assertRaisesRegex(FirmwareServerError, 'CRC'):
            select_product(self.origin, '005')

    def test_d133_browse_fetches_original_signature_and_checks_metadata(self):
        self.set_file('d133', '系统更新.cpio', '1.0.170', cpio())
        item, = list_firmware(self.origin).items
        prepared = download_firmware(self.origin, item)
        self.assertEqual((prepared.wireless.payload.signature, prepared.wireless.payload.filename),
                         (self.signature, self.file['name']))
        self.assertEqual(self.requests[-2:],
                         [('/board/v1/begin/d133/' + FILE_ID, {}), (self.file_route, {})])
        with self.assertRaisesRegex(FirmwareServerError, '元数据'):
            download_firmware(self.origin, replace(item, sha256='0' * 64))
        self.assertEqual(self.requests[-1][0], '/board/v1/begin/d133/' + FILE_ID)

    def test_d133_scan_uses_signature_from_product_lookup(self):
        self.set_file('d133', '系统更新.cpio', '1.0.170', cpio())
        prepared = select_product(self.origin, '001')
        self.assertEqual(prepared.wireless.payload.signature, self.signature)
        self.assertEqual(len(self.requests), 2)
        self.signature = b'invalid'
        with self.assertRaisesRegex(FirmwareServerError, '配套签名'):
            select_product(self.origin, '001')

    def test_rejects_digest_size_and_chip_mismatches(self):
        item, = list_firmware(self.origin).items
        self.payload = HEX[:-1] + b'X'
        with self.assertRaisesRegex(FirmwareServerError, 'SHA-256'):
            download_firmware(self.origin, item)
        self.payload = HEX[:-1]
        with self.assertRaisesRegex(FirmwareServerError, '长度'):
            download_firmware(self.origin, item)
        self.set_file('pic24', item.name, item.version, HEX)
        with self.assertRaisesRegex(FirmwareServerError, '目标或版本'):
            select_product(self.origin, '013')

    def test_never_redirects_or_downloads_unbound_unsafe_names(self):
        self.responses['/api/products/lookup'] = (404, b'not bound')
        with self.assertRaisesRegex(FirmwareServerError, '未查到'):
            select_product(self.origin, 'missing')
        self.responses['/api/products/lookup'] = (302, b'moved')
        with self.assertRaisesRegex(FirmwareServerError, 'HTTP 302'):
            select_product(self.origin, 'missing')
        del self.responses['/api/products/lookup']
        for name in ('../app.hex', r'..\app.hex', 'NUL.hex', 'CON .hex', 'COM¹.hex', 'app:other.hex'):
            self.file['name'] = name
            with self.subTest(name=name), self.assertRaisesRegex(FirmwareServerError, '文件名无效'):
                select_product(self.origin, '001')
        self.assertTrue(all(route == '/api/products/lookup' for route, _ in self.requests))


if __name__ == '__main__':
    unittest.main()
