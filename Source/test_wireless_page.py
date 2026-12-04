"""验证文件驱动的无线烧录路由和共用停止按钮，不连接设备。"""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import local_tcp_gui as gui
from test_d133_proxy import cpio


class WirelessPageTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        app = gui.LocalTcpApp.__new__(gui.LocalTcpApp)
        self.app = app
        app.root = Mock()
        app.is_running = False
        app.firmware_server_serial = 0
        app.wireless_firmware = None
        app.base_dir = self.folder
        app.w78_chunk_size = 32768
        for name in ('wireless_mode_var', 'wireless_file_name_var', 'wireless_file_detail_var',
                     'wireless_target_label_var', 'w78_progress', 'w78_percent_var',
                     'w78_progress_text_var', 'w78_stage_labels', 'd133_proxy_status_var',
                     'wireless_start_button', 'wireless_browse_button', '_paint_wireless_stages',
                     '_append_log', '_show_wireless_mode'):
            setattr(app, name, Mock())

    def write(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return path

    def test_common_file_picker_autodetects_and_invalid_input_clears_previous_job(self):
        app = self.app
        app._refresh_wireless_controls()
        self.assertEqual(app.wireless_start_button.configure.call_args.kwargs['state'], gui.tk.DISABLED)
        filename = self.write('显示示例.hex', b':02000400414277\n:00000001FF\n')
        with patch.object(gui.filedialog, 'askopenfilename', return_value=str(filename)) as browse:
            app._choose_wireless_file()
        self.assertEqual(browse.call_args.kwargs['filetypes'][0][1], ('*.hex', '*.cpio', '*.d133cfg'))
        self.assertEqual(app.wireless_firmware.kind, 'w78')
        self.assertEqual(app.wireless_file_name_var.set.call_args.args[0], filename.name)
        self.assertEqual(app.wireless_target_label_var.set.call_args.args[0], 'W78E516DDG')
        app.wireless_start_button.configure.assert_called_with(text='开始烧录', state=gui.tk.NORMAL)
        invalid = self.write('损坏.hex', b'invalid')
        self.assertFalse(app._set_wireless_file(invalid))
        self.assertIsNone(app.wireless_firmware)
        app.wireless_target_label_var.set.assert_called_with('无法识别')
        app.wireless_start_button.configure.assert_called_with(text='开始烧录', state=gui.tk.DISABLED)
        with patch.object(gui.wireless_batch, 'start') as start:
            app._start_wireless()
        start.assert_not_called()

    def test_w78_confirms_even_for_one_station_before_routing_hex(self):
        app = self.app
        filename = self.write('通用.hex', b':02000400414277\n:00000001FF\n')
        self.assertTrue(app._set_wireless_file(filename))
        targets, key = [SimpleNamespace(host='192.0.2.10', port=5000)], bytes(32)
        with patch.object(gui.wireless_batch, 'inputs', return_value=(targets, key)) as inputs, \
                patch.object(gui.wireless_batch, 'start') as start, \
                patch.object(gui.messagebox, 'askyesno', side_effect=(False, True)) as confirm:
            app._start_wireless()
            start.assert_not_called()
            app._start_wireless()
        inputs.assert_called_with(app, 'hex')
        self.assertIn('接的是 W78E516DDG', confirm.call_args.args[1])
        self.assertEqual(start.call_args.args[:5], (app, 'hex', '无线烧录', targets, key))

    def test_d133_system_and_profile_route_to_one_usb_action(self):
        app = self.app
        ota = self.write('系统更新.cpio', cpio())
        self.write(ota.name + '.sig', b'test signature')
        config_body = (b'D133-HWCFG/3\nD133CBS\nD133CBV-QFN88-V1-2\nWJ101E5TAAUMNG10#\nCS001\n'
                       b'ILI9881C-04T00GA MIPI-4L\nILI9881C\nGT9271\n800,1280\n')
        profile = self.write('独立配置.d133cfg', config_body + sha256(config_body).digest())
        for path, kind, caption in ((ota, 'd133', '开始更新'), (profile, 'd133cfg', '登记配置')):
            with self.subTest(kind=kind), patch.object(gui.d133_proxy_ui, 'd133_render_package'), \
                    patch.object(gui.d133_proxy_ui, 'start_update') as update:
                self.assertTrue(app._set_wireless_file(path))
                self.assertEqual(app.wireless_firmware.kind, kind)
                app.wireless_mode_var.set.assert_called_with(gui.WIRELESS_D133_MODE)
                app.wireless_start_button.configure.assert_called_with(text=caption, state=gui.tk.NORMAL)
                app._start_wireless()
                update.assert_called_once_with(app, app.wireless_firmware)

    def test_shared_stop_preserves_usb_stage_while_viewing_another_page(self):
        for committed, status in ((False, '取消未提交事务'), (True, '仅停止电脑等待')):
            with self.subTest(committed=committed):
                app = gui.LocalTcpApp.__new__(gui.LocalTcpApp)
                app.active_page_key = 'home'
                app.is_running = app.d133_proxy_running = True
                app.d133_proxy_committed = committed
                app.stop_event = threading.Event()
                app.task_thread = Mock()
                app.task_thread.is_alive.return_value = True
                app.stop_button = Mock()
                app.d133_proxy_status_var = Mock()
                app._append_log = Mock()
                app._set_status = Mock()

                app._stop_operation()
                self.assertTrue(app.stop_event.is_set())
                app.stop_button.configure.assert_called_once_with(state='disabled')
                self.assertIn(status, app.d133_proxy_status_var.set.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
