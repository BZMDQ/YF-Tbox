"""在离线环境验证扫码与服务器选档只准备任务，不触发设备操作。"""

from pathlib import Path
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import local_tcp_gui as gui


class FirmwareServerFlowTests(unittest.TestCase):
    def setUp(self):
        self.app = app = gui.LocalTcpApp.__new__(gui.LocalTcpApp)
        app.root = Mock()
        app.firmware_server = 'http://127.0.0.1:8770'
        app.firmware_server_pending = False
        app.firmware_server_serial = 0
        app.is_running = False
        app.close_pending = False
        app.active_page_key = 'home'
        app.ota_board_var = Mock()
        app.ota_board_var.get.return_value = 'D133CBS · ArtInChip'
        app.wireless_firmware = object()
        app.package_path = Path('上一次.ota.bin')
        app.package_version = '1.0.0'
        app.server_ota_data = b'old package'
        for name in (
            'server_scan_var', 'package_var', 'package_hint_var', 'wireless_mode_var',
            'wireless_file_name_var', 'wireless_file_detail_var', 'wireless_target_label_var',
            'w78_progress', 'w78_percent_var', 'w78_progress_text_var', 'w78_stage_labels',
            '_set_status', '_append_log', '_start_task', '_start_wireless', '_upload_ota',
            '_select_ota_board', '_apply_wireless_firmware', '_refresh_wireless_controls',
            '_paint_wireless_stages', '_show_wireless_mode', '_fetch_from_firmware_server',
        ):
            setattr(app, name, Mock())
        app._show_page = Mock(side_effect=lambda page: setattr(app, 'active_page_key', page))
        app._select_ota_board.side_effect = lambda board: setattr(app.ota_board_var.get, 'return_value', board)

    def complete_request(self, result=None, error=''):
        _operation, callback = self.app._fetch_from_firmware_server.call_args.args
        callback(result, error)

    def assert_no_device_operation(self):
        self.app._start_task.assert_not_called()
        self.app._start_wireless.assert_not_called()
        self.app._upload_ota.assert_not_called()

    def test_scanner_keeps_exact_code_and_jumps_to_wireless_burn(self):
        app = self.app
        # 首页首次扫码时，无线烧录页还没构建。
        app.w78_progress = None
        app.server_scan_var.get.return_value = '000w78-X1'
        item = SimpleNamespace(name='面板.hex', target='w78')
        firmware = SimpleNamespace(kind='w78', path=Path(item.name))
        selection = SimpleNamespace(item=item, wireless=firmware, ota_data=None)
        with patch.object(gui.firmware_server, 'select_product', return_value=selection) as lookup:
            self.assertEqual(app._submit_firmware_scan(), 'break')
            operation, callback = app._fetch_from_firmware_server.call_args.args
            callback(operation(app.firmware_server), '')
        lookup.assert_called_once_with(app.firmware_server, '000w78-X1')
        app._show_page.assert_called_once_with('w78')
        app._apply_wireless_firmware.assert_called_once_with(firmware)
        self.assert_no_device_operation()

    def test_server_catalog_routes_f750_to_its_system_upgrade(self):
        app = self.app
        item = SimpleNamespace(name='测试_F750.ota.bin', target='f750', version='1.2.3')
        payload = b'verified image'
        selection = SimpleNamespace(item=item, wireless=None, ota_data=payload)
        with patch.object(gui.firmware_server, 'download_firmware', return_value=selection) as download:
            app._select_server_item(item)
            operation, callback = app._fetch_from_firmware_server.call_args.args
            callback(operation(app.firmware_server), '')
        download.assert_called_once_with(app.firmware_server, item)
        app._show_page.assert_called_once_with('ota')
        app._select_ota_board.assert_called_once_with('STM32F750')
        self.assertEqual(Path(app.package_path).name, item.name)
        self.assertEqual(app.package_version, item.version)
        self.assertIs(app.server_ota_data, payload)
        app._apply_wireless_firmware.assert_not_called()
        self.assert_no_device_operation()

    def test_f750_upload_uses_the_server_snapshot_instead_of_a_local_path(self):
        app = self.app
        app.package_path = Path('服务器包.ota.bin')
        app.package_version = '1.2.3'
        app.server_ota_data = b'server image'
        app._ota_target_hosts = Mock(return_value=['192.0.2.10'])
        app._connection_inputs = Mock(return_value=(SimpleNamespace(port=5000), bytes(32)))
        app._reset_ota_target_rows = Mock()
        app.connection_summary_var = Mock()
        with patch.object(gui.messagebox, 'askyesno', return_value=True):
            gui.LocalTcpApp._upload_ota(app)
        app._start_task.assert_called_once()
        _title, action = app._start_task.call_args.args
        # 在网络连接前截住校验，确认读取的是已下载的快照。
        with patch.object(gui, 'validate_package', side_effect=ValueError('测试停止')) as validate:
            with self.assertRaisesRegex(ValueError, '测试停止'):
                action(None, None, threading.Event())
        validate.assert_called_once_with(app.server_ota_data)

    def test_lookup_failure_discards_previous_firmware_without_jumping(self):
        app = self.app
        app.server_scan_var.get.return_value = '未绑定的码'
        app._submit_firmware_scan()
        self.complete_request(error='这个产品码还没有绑定烧录文件')
        app._show_page.assert_not_called()
        app._apply_wireless_firmware.assert_not_called()
        self.assertIsNone(app.wireless_firmware)
        self.assertIsNone(app.package_path)
        self.assertIsNone(app.server_ota_data)
        self.assertFalse(app.firmware_server_pending)
        self.assertIn('没有绑定', app._set_status.call_args.args[0])
        self.assert_no_device_operation()

    def test_result_from_a_retired_request_cannot_replace_another_selection(self):
        app = self.app
        app.server_scan_var.get.return_value = '旧服务器条码'
        app._submit_firmware_scan()
        app._invalidate_firmware_server_selection()
        active = Path('本地.ota.bin')
        app.package_path = active
        self.complete_request(SimpleNamespace())
        self.assertIs(app.package_path, active)
        app._show_page.assert_not_called()
        self.assert_no_device_operation()

    def test_active_device_operation_does_not_accept_a_new_server_selection(self):
        app = self.app
        app.is_running = True
        app.server_scan_var.get.return_value = '001'
        app._submit_firmware_scan()
        app._select_server_item(SimpleNamespace(name='界面.hex', target='w78'))
        app._fetch_from_firmware_server.assert_not_called()
        self.assertEqual(app.package_path, Path('上一次.ota.bin'))
        app._show_page.assert_not_called()
        self.assert_no_device_operation()


if __name__ == '__main__':
    unittest.main()
