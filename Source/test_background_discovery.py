"""使用模拟时钟验证后台扫描调度，不连接网络。"""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import background_discovery as discovery


class BackgroundDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.clock = patch.object(discovery, 'monotonic', lambda: self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        root = SimpleNamespace(bind=Mock(), after=Mock(return_value='timer'),
                               after_cancel=Mock(), grab_current=Mock(return_value=None))
        self.app = SimpleNamespace(root=root, close_pending=False, is_running=False,
                                   firmware_server_pending=False, stlink_check_running=False,
                                   device_name_sync_running=False, device_scan_running=False,
                                   _discover_devices=Mock())
        self.scheduler = discovery.BackgroundDiscovery(self.app)

    def tick(self, now):
        self.now = now
        self.scheduler.tick()

    def test_startup_once_then_idle_with_interval(self):
        self.scheduler.start()
        self.scheduler.start()
        self.app.root.after.assert_called_once()
        self.assertEqual(self.app.root.after.call_args.args[0], discovery.STARTUP_DELAY_MS)
        self.app._discover_devices.assert_not_called()
        self.tick(1)
        self.tick(44)
        self.app._discover_devices.assert_called_once_with(startup=True)
        self.tick(45)
        self.tick(164)
        self.assertEqual(self.app._discover_devices.call_count, 2)
        self.tick(165)
        self.assertEqual(self.app._discover_devices.call_count, 3)
        self.assertEqual(self.app._discover_devices.call_args.kwargs, {'background': True})

    def test_modal_and_firmware_selection_defer_discovery(self):
        self.app.root.grab_current.return_value = object()
        self.tick(1)
        self.app.root.grab_current.return_value = None
        self.app.firmware_server_pending = True
        self.tick(50)
        self.app._discover_devices.assert_not_called()
        self.app.firmware_server_pending = False
        self.tick(51)
        self.tick(94)
        self.app._discover_devices.assert_called_once_with(startup=True)
        self.now = 95
        self.scheduler.note_activity()
        self.tick(139)
        self.app._discover_devices.assert_called_once_with(startup=True)
        self.app.device_scan_running = True
        self.tick(140)
        self.app._discover_devices.assert_called_once_with(startup=True)
        self.app.device_scan_running = False
        self.tick(141)
        self.assertEqual(self.app._discover_devices.call_args.kwargs, {'background': True})

    def test_stop_cancels_timer_and_late_callbacks(self):
        self.scheduler.start()
        self.scheduler.stop()
        self.app.root.after_cancel.assert_called_once_with('timer')
        self.tick(70)
        self.app._discover_devices.assert_not_called()
        self.app.root.after.assert_called_once()
