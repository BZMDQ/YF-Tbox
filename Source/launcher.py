"""Load the portable toolbox and apply the current workflow patch."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import encodings.idna
import json
import os
import tempfile
from pathlib import Path

import patch_toolbox
import localization


def _bundle_dir() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def _load_pyc(module_name: str, filename: str):
    path = _bundle_dir() / filename
    loader = importlib.machinery.SourcelessFileLoader(module_name, str(path))
    spec = importlib.util.spec_from_loader(module_name, loader)
    if spec is None:
        raise ImportError(f"无法加载内置模块：{filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    loader.exec_module(module)
    return module


def main() -> None:
    # The original GUI imports local_tcp_client by module name.
    _load_pyc("local_tcp_client", "local_tcp_client.pyc")
    _load_pyc("d133_ota_client", "d133_ota_client.pyc")
    # 目录扫描与界面共享同一个客户端实例，确保异常类型一致。
    import device_directory
    import test_fixture_ui
    gui = _load_pyc("local_tcp_gui_orig", "local_tcp_gui_orig.pyc")
    device_directory.install(gui)
    test_fixture_ui.install(gui)
    patch_toolbox.apply(gui)
    d133_ota_ui = _load_pyc("d133_ota_ui", "d133_ota_ui.pyc")
    d133_ota_ui.install(gui)
    localization.install(gui)
    if len(sys.argv) == 3 and sys.argv[1] == '--startup-check':
        report = Path(sys.argv[2])
        root = None
        try:
            with tempfile.TemporaryDirectory(prefix='toolbox_startup_') as directory:
                gui.settings_file = lambda: Path(directory) / 'settings.json'
                root = gui.ctk.CTk()
                root.withdraw()
                errors = []
                root.report_callback_exception = lambda *error: errors.append(str(error))
                app = gui.LocalTcpApp(root)
                root.update_idletasks()
                # Isolated diagnostic only: never connect to a board or write its name.
                app._sync_device_name = lambda *_args: None
                def widgets(parent):
                    for child in parent.winfo_children():
                        yield child
                        yield from widgets(child)
                # 设备页按需创建，隔离检查时主动切换后再调用控件。
                app._show_page('devices')
                root.update_idletasks()
                page = app.page_rails['devices']
                entries = [w for w in widgets(page) if isinstance(w, gui.ctk.CTkEntry)]
                button = next(w for w in widgets(page) if isinstance(w, gui.ctk.CTkButton)
                              and w.cget('text') == '添加到列表')
                entries[0].insert(0, '192.168.21.107')
                entries[1].insert(0, '123')
                button.invoke()
                if errors:
                    raise RuntimeError('; '.join(errors))
                # D133 验证只构建页面、切换开发板和校验本地包，不建立任何网络连接。
                app._show_page('ota')
                assert 'App' not in app.browse_button.cget('text')
                assert not hasattr(app, '_upload_app')
                # 通过实际选档控件验证自动识别，不发起任何烧录或网络请求。
                # 首次从总览扫码时，无线页还未初始化，也要能清除旧选档状态。
                assert app.w78_progress is None
                app._clear_wireless_file()
                app._show_page('w78')
                assert 'd133_usb' not in app.nav_buttons and 'd133_usb' not in app.page_builders
                assert not any(hasattr(app, name) for name in (
                    'wireless_hex_choice', 'wireless_d133_choice', 'w78_target_selector'))
                assert app.wireless_firmware is None
                assert app.wireless_start_button.cget('state') == 'disabled'
                assert app.wireless_mode_var.get() == gui.WIRELESS_HEX_MODE
                assert app.wireless_hex_card.winfo_manager() == 'grid'
                assert not app.wireless_d133_card.winfo_manager()
                w78_file = Path(directory) / 'W78 示例.hex'
                w78_file.write_bytes(b':02000400414277\n:00000001FF\n')
                ask_file = gui.filedialog.askopenfilename
                try:
                    gui.filedialog.askopenfilename = lambda **_options: str(w78_file)
                    app.wireless_browse_button.invoke()
                finally:
                    gui.filedialog.askopenfilename = ask_file
                assert app.wireless_firmware.kind == 'w78' and app.wireless_firmware.verify_target
                assert app.wireless_file_name_var.get() == w78_file.name
                assert app.wireless_target_label_var.get() == 'W78E516DDG'
                assert app.wireless_start_button.cget('state') == 'normal'
                pic24_file = Path(directory) / 'PIC24 示例.hex'
                pic24_file.write_bytes(
                    b':0400000010220000CA\n:020000040005F5\n:0657F800FF7F0000FF7FAF\n:00000001FF\n')
                assert app._set_wireless_file(pic24_file)
                assert app.wireless_firmware.kind == 'pic24'
                assert app.wireless_target_label_var.get() == 'PIC24FJ256DA210'
                assert app.wireless_start_button.cget('text') == '开始烧录'
                hex_targets = app.wireless_targets['hex']
                for address in ('192.0.2.10', '192.0.2.11', '192.0.2.11'):
                    app.w78_host_var.set(address)
                    hex_targets.add_button.invoke()
                assert hex_targets.hosts == ['192.0.2.10', '192.0.2.11']
                assert list(hex_targets.rows) == hex_targets.hosts
                from hashlib import sha256
                profile = (b'D133-HWCFG/3\nD133CBS\nD133CBV-QFN88-V1-2\nWJ101E5TAAUMNG10#\nCS001\n'
                           b'ILI9881C-04T00GA MIPI-4L\nILI9881C\nGT9271\n800,1280\n')
                d133_file = Path(directory) / '屏幕示例.d133cfg'
                d133_file.write_bytes(profile + sha256(profile).digest())
                assert app._set_wireless_file(d133_file)
                assert app.wireless_firmware.kind == 'd133cfg'
                assert app.wireless_start_button.cget('text') == '登记配置'
                assert app.active_page_key == 'w78' and app.wireless_mode_var.get() == gui.WIRELESS_D133_MODE
                assert app.wireless_d133_card.winfo_manager() == 'grid'
                assert not app.wireless_hex_card.winfo_manager()
                usb_entries = [widget for widget in widgets(app.wireless_d133_card)
                               if isinstance(widget, gui.ctk.CTkEntry)]
                assert usb_entries == [app.d133_proxy_host_entry], "USB 页应只保留 IP 输入"
                assert len(app.d133_proxy_stage_labels) == len(app.w78_stage_labels) == 3
                usb_targets = app.wireless_targets['d133']
                assert not usb_targets.hosts and list(hex_targets.rows) == hex_targets.hosts
                app.d133_proxy_host_var.set('192.0.2.20')
                usb_targets.add_button.invoke()
                assert list(usb_targets.rows) == ['192.0.2.20']
                usb_targets.rows['192.0.2.20'][2].invoke()
                assert not usb_targets.hosts and not usb_targets.rows
                invalid = Path(directory) / '损坏.hex'
                invalid.write_bytes(b'not a HEX file')
                assert not app._set_wireless_file(invalid)
                assert app.wireless_firmware is None
                assert app.wireless_start_button.cget('state') == 'disabled'
                assert app.wireless_target_label_var.get() == '无法识别'
                assert app.wireless_mode_var.get() == gui.WIRELESS_HEX_MODE
                assert app.wireless_hex_card.winfo_manager() == 'grid'
                assert not app.wireless_d133_card.winfo_manager()
                assert list(hex_targets.rows) == hex_targets.hosts == ['192.0.2.10', '192.0.2.11']
                # BOOT检查只创建入口和做本地/权限判定，不调用任何网络函数。
                import boot_update_client
                app._show_page('boot')
                assert 'boot' in app.nav_buttons and app.boot_start_button is not None
                app.host_var.set('127.0.0.1')
                app.key_path = None
                app.manual_key_var.set('')
                try:
                    app._boot_connection_inputs()
                except ValueError as exc:
                    assert 'Key' in str(exc)
                else:
                    raise AssertionError('BOOT入口仍允许空Key')
                boot_version = None
                test_boot = os.environ.get('BOOT_UPDATE_TEST_PACKAGE')
                if test_boot:
                    boot_version = boot_update_client.load_package(test_boot).version
                # 旧独立 App 包必须在本地拒绝，不得发起网络请求。
                for suffix in ('.fapp', '.fappb'):
                    try:
                        app._set_package(Path(directory) / ('retired' + suffix))
                    except ValueError as exc:
                        assert '系统 OTA' in str(exc)
                    else:
                        raise AssertionError('仍接受独立 App 包')
                app._select_ota_board('D133CBS · ArtInChip')
                assert app.ota_board_var.get() == 'D133CBS · ArtInChip'
                assert app.package_path is None
                assert app.boot_start_button.cget('state') == 'disabled'
                assert app.boot_browse_button.cget('state') == 'disabled'
                assert app.nav_buttons['boot'].cget('state') == 'disabled'
                try:
                    app._boot_connection_inputs()
                except ValueError as exc:
                    assert 'D133' in str(exc)
                else:
                    raise AssertionError('D133模式可以进入BOOT协议')
                package_version = None
                test_package = os.environ.get('D133_OTA_TEST_PACKAGE')
                if test_package:
                    app._set_package(Path(test_package))
                    package_version = app.package_version
                    assert package_version
                root.update_idletasks()
                app._select_ota_board('STM32F750')
                assert app.nav_buttons['boot'].cget('state') == 'normal'
                assert 'App' not in app.browse_button.cget('text')
                # 模拟后台返回，验证已打包的扫码控件、任务路由和开始按钮仍分开。
                from types import SimpleNamespace
                callbacks = []
                real_fetch = app._fetch_from_firmware_server
                app._fetch_from_firmware_server = lambda _operation, callback: callbacks.append(callback)
                try:
                    app._show_page('home')
                    assert app.server_scan_entry.winfo_manager() == 'pack'
                    app.server_scan_var.set('000ABC')
                    assert app._submit_firmware_scan() == 'break'
                    assert app.firmware_server_pending and app.active_page_key == 'home'
                    callbacks.pop()(SimpleNamespace(wireless=gui.pick_wireless_firmware(w78_file)), '')
                    assert app.active_page_key == 'w78'
                    assert app.wireless_firmware.kind == 'w78' and not app.is_running
                    app._show_page('ota')
                    app._select_ota_board('D133CBS · ArtInChip')
                    item = SimpleNamespace(name='服务器测试.ota.bin', version='1.5.39')
                    assert app._select_server_item(item)
                    callbacks.pop()(SimpleNamespace(wireless=None, item=item, ota_data=b'checked'), '')
                    assert app.active_page_key == 'ota' and app.ota_board_var.get() == 'STM32F750'
                    assert app.package_path.name == item.name and app.server_ota_data == b'checked'
                    assert not app.is_running
                finally:
                    app._fetch_from_firmware_server = real_fetch
                app._show_page('listen')
                assert app.listen_button.cget('text') == '保持信息连接'
                report.write_text(json.dumps({'ok': True, 'version': gui.APP_VERSION,
                                              'pages': list(app.pages),
                                              'device_metrics': list(app.device_metric_vars),
                                              'device_page_created': True, 'd133_selector_checked': True,
                                              'unified_system_ota_only': True,
                                              'listen_ui_checked': True,
                                              'wireless_modes_checked': True,
                                              'wireless_file_autodetection_checked': True,
                                              'firmware_server_routing_checked': True,
                                              'boot_entry_checked': True,
                                              'boot_key_required': True,
                                              'boot_d133_isolation_checked': True,
                                              'boot_package_version': boot_version,
                                              'd133_ota_package_version': package_version}, ensure_ascii=False), encoding='utf-8')
        except Exception as exc:
            report.write_text(json.dumps({'ok': False, 'error': str(exc)}), encoding='utf-8')
            sys.exit(1)
        finally:
            if root is not None:
                root.destroy()
        return
    gui.main()


if __name__ == "__main__":
    main()



