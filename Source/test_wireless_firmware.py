"""用临时文件验证无线烧录目标识别，不连接工位。"""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from test_d133_proxy import cpio
from wireless_firmware import pick_wireless_firmware


def hex_record(address, kind, data):
    record = bytes((len(data), address >> 8, address & 255, kind)) + data
    return b':' + (record + bytes((-sum(record) & 255,))).hex().upper().encode('ascii')


class WirelessFirmwareTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)

    def write(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return path

    def write_hex(self, name, *records, dos_eof=False):
        data = b'\r\n'.join([*records, b':00000001FF', b''])
        return self.write(name, data + (b'\x1a' if dos_eof else b''))

    def test_pic24_uses_contents_and_preserves_validated_snapshot(self):
        path = self.write_hex(
            '通用名称.HEX', hex_record(0, 0, b'\x10\x22\0\0'),
            hex_record(0, 4, b'\0\5'), hex_record(0x57F8, 0, b'\xff\x7f\0\0\xff\x7f'))
        job = pick_wireless_firmware(path)
        self.assertEqual((job.kind, job.target, job.path), ('pic24', 'PIC24FJ256DA210', path.resolve()))
        self.assertEqual(job.name, path.name)
        self.assertEqual(job.wire_name, b'____.hex')
        self.assertFalse(job.verify_target)
        self.assertFalse(job.has_eof_marker)
        path.write_bytes(b'irrelevant')
        self.assertTrue(job.payload.endswith(b':00000001FF\n'))

    def test_w78_reports_extent_and_dos_eof_and_requires_confirmation(self):
        path = self.write_hex('legacy.hex', hex_record(4, 0, b'AB'), dos_eof=True)
        job = pick_wireless_firmware(path)
        self.assertEqual((job.kind, job.target, job.extent), ('w78', 'W78E516DDG', 6))
        self.assertEqual(job.payload, path.read_bytes()[:-1])
        self.assertTrue(job.has_eof_marker)
        self.assertTrue(job.verify_target)

    def test_damaged_pic24_does_not_fall_through_to_w78(self):
        data = hex_record(0, 0, b'ABC')
        with self.assertRaisesRegex(ValueError, 'PIC24.*配置字'):
            pick_wireless_firmware(self.write_hex('PIC-24-demo.hex', data))
        # 通用文件名也不会让含有 PIC24 高地址配置字的错误文件转进 W78。
        with self.assertRaisesRegex(ValueError, 'CW1 保留位'):
            pick_wireless_firmware(self.write_hex('generic.hex', data, hex_record(0, 4, b'\0\5'),
                                                hex_record(0x57F8, 0, b'\xff\x7f\0\0\xff\xff')))

    def test_rejects_stm32_or_non_wireless_packages(self):
        stm32 = self.write_hex('system.hex', hex_record(0, 4, b'\x08\0'), hex_record(0, 0, b'AB'))
        with self.assertRaisesRegex(ValueError, 'ST-LINK'):
            pick_wireless_firmware(stm32)
        with self.assertRaisesRegex(ValueError, 'Intel HEX'):
            pick_wireless_firmware(self.write('firmware.ota.bin', b'x'))

    def test_recognizes_d133_system_and_preserves_same_name_signature(self):
        path = self.write('系统更新.cpio', cpio())
        with self.assertRaises(OSError):
            pick_wireless_firmware(path)
        self.write(path.name + '.sig', b'Signature')
        job = pick_wireless_firmware(path)
        self.assertEqual((job.kind, job.target, job.version), ('d133', 'D133', '1.0.170'))
        self.assertEqual((job.payload.signature, job.payload.filename), (b'Signature', path.name))

    def test_recognizes_d133_screen_configuration_and_checks_integrity(self):
        fields = (b'D133-HWCFG/3\nD133CBS\nD133CBV-QFN88-V1-2\nWJ101E5TAAUMNG10#\nCS001\n'
                  b'ILI9881C-04T00GA MIPI-4L\nILI9881C\nGT9271\n800,1280\n')
        path = self.write('屏幕.d133cfg', fields + sha256(fields).digest())
        job = pick_wireless_firmware(path)
        self.assertEqual((job.kind, job.target, job.payload.code), ('d133cfg', 'D133', 'WJ101E5TAAUMNG10#'))
        path.write_bytes(fields + bytes(32))
        with self.assertRaisesRegex(ValueError, '完整性'):
            pick_wireless_firmware(path)


if __name__ == '__main__':
    unittest.main()
