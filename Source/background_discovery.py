"""主窗口启动和空闲时的设备发现调度。"""

from time import monotonic


STARTUP_DELAY_MS = 350
CHECK_INTERVAL_MS = 2000
IDLE_SECONDS = 45
IDLE_SCAN_INTERVAL = 120


class BackgroundDiscovery:
    def __init__(self, app):
        self.app = app
        self.root = app.root
        self.startup_pending = True
        self.last_activity = monotonic()
        self.next_idle_scan = self.last_activity + IDLE_SECONDS
        self.timer = None
        self.stopped = False

    def start(self):
        if self.timer is not None or self.stopped:
            return
        for event in ('<KeyPress>', '<ButtonPress>', '<MouseWheel>'):
            self.root.bind(event, self.note_activity, add='+')
        # 先让主窗口完成绘制，再由原有后台线程执行设备发现。
        self.timer = self.root.after(STARTUP_DELAY_MS, self.tick)

    def note_activity(self, _event=None):
        self.last_activity = monotonic()

    def tick(self):
        self.timer = None
        if self.stopped or self.app.close_pending:
            return
        app = self.app
        now = monotonic()
        busy = (app.is_running or app.firmware_server_pending or app.stlink_check_running
                or app.device_name_sync_running or getattr(app, 'device_name_sync_pending', None)
                or self.root.grab_current() is not None)
        if busy:
            # 作业或对话框结束后，重新累计空闲时间。
            self.last_activity = now
        elif not app.device_scan_running:
            if self.startup_pending:
                self.startup_pending = False
                app._discover_devices(startup=True)
            elif now >= self.next_idle_scan and now - self.last_activity >= IDLE_SECONDS:
                self.next_idle_scan = now + IDLE_SCAN_INTERVAL
                app._discover_devices(background=True)
        self.timer = self.root.after(CHECK_INTERVAL_MS, self.tick)

    def stop(self):
        self.stopped = True
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None
