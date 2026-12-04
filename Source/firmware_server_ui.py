"""测机服务器选档窗口与 USB 键盘扫码入口。"""

from tkinter import ttk


TARGETS = {'w78': 'W78', 'pic24': 'PIC24', 'd133': 'D133', 'f750': 'F750'}


def build_scan_entry(app, gui, parent):
    colors = gui.COLORS
    entry = gui.ctk.CTkEntry(
        parent, textvariable=app.server_scan_var, placeholder_text='扫描产品码',
        width=146, height=32, corner_radius=8, font=app._font(11),
        border_color=colors['border'], fg_color=colors['input'],
        text_color=colors['text'], placeholder_text_color=colors['muted'],
    )
    # 扫码枪模拟键盘，只在输入框内处理回车，避免拦截其他页面的输入。
    entry.bind('<Return>', app._submit_firmware_scan)
    entry.bind('<KP_Enter>', app._submit_firmware_scan)
    return entry


def open_catalog(app, gui):
    existing = getattr(app, 'server_catalog_window', None)
    if existing is not None and existing.winfo_exists():
        existing.lift()
        return existing
    if app.is_running:
        return None

    colors = gui.COLORS
    ctk = gui.ctk
    dialog = ctk.CTkToplevel(app.root, fg_color=colors['background'])
    app.server_catalog_window = dialog
    dialog.title('服务器文件')
    dialog.geometry('770x480')
    dialog.minsize(650, 410)
    dialog.transient(app.root)

    card = app._card(dialog)
    card.pack(fill='both', expand=True, padx=15, pady=15)
    top = ctk.CTkFrame(card, fg_color='transparent')
    top.pack(fill='x', padx=16, pady=(14, 10))
    search_text = gui.tk.StringVar(master=dialog)
    search = ctk.CTkEntry(
        top, textvariable=search_text, placeholder_text='搜索文件',
        font=app._font(11), height=34, corner_radius=8, border_color=colors['border'],
        fg_color=colors['input'], text_color=colors['text'],
    )
    search.pack(side='left', fill='x', expand=True)
    target_menu = ctk.CTkOptionMenu(
        top, values=['全部目标'] + list(TARGETS.values()), width=112, height=34,
        font=app._font(11, 'bold'), fg_color=colors['soft'], text_color=colors['text'],
        button_color=colors['teal'], button_hover_color=colors['teal_hover'],
        dropdown_fg_color=colors['card'], dropdown_text_color=colors['text'],
    )
    target_menu.pack(side='left', padx=(8, 0))
    refresh = ctk.CTkButton(
        top, text='刷新', width=62, height=34, font=app._font(11, 'bold'),
        fg_color=colors['soft'], text_color=colors['text'], hover_color=colors['border'],
    )
    refresh.pack(side='left', padx=(8, 0))

    table = ctk.CTkFrame(card, fg_color=colors['card'], border_width=1, border_color=colors['border'])
    table.pack(fill='both', expand=True, padx=16)
    table.rowconfigure(0, weight=1)
    table.columnconfigure(0, weight=1)
    style = ttk.Style(dialog)
    style.configure('ServerCatalog.Treeview', background=colors['card'], fieldbackground=colors['card'],
                    foreground=colors['text'], borderwidth=0, rowheight=30, font=(app.font_family, 10))
    style.map('ServerCatalog.Treeview', background=[('selected', colors['success_bg'])],
              foreground=[('selected', colors['success_text'])])
    style.configure('ServerCatalog.Treeview.Heading', font=(app.font_family, 10, 'bold'))
    columns = ('name', 'target', 'folder', 'version')
    tree = ttk.Treeview(table, columns=columns, show='headings', selectmode='browse',
                        style='ServerCatalog.Treeview')
    for column, heading, width in zip(columns, ('文件名', '目标', '文件夹', '版本'), (330, 74, 118, 82)):
        tree.heading(column, text=heading)
        tree.column(column, width=width, minwidth=width if column != 'name' else 178,
                    stretch=column == 'name', anchor='w')
    tree.grid(row=0, column=0, sticky='nsew', padx=(1, 0), pady=1)
    scrollbar = ctk.CTkScrollbar(table, command=tree.yview)
    scrollbar.grid(row=0, column=1, sticky='ns', pady=2)
    tree.configure(yscrollcommand=scrollbar.set)

    footer = ctk.CTkFrame(card, fg_color='transparent')
    footer.pack(fill='x', padx=16, pady=(10, 14))
    actions = ctk.CTkFrame(footer, fg_color='transparent')
    actions.pack(side='right')
    status = ctk.CTkLabel(footer, text='', anchor='w', font=app._font(11),
                          text_color=colors['muted'], justify='left', wraplength=380)
    status.pack(side='left', fill='x', expand=True, padx=(0, 8))
    selected_name = ctk.CTkLabel(card, text='', anchor='w', justify='left', font=app._font(11),
                                 text_color=colors['muted'], wraplength=535)
    selected_name._toolbox_user_data = True  # 文件名是数据，保留原始字形。

    closed = False
    loading = False
    catalog = None
    visible = {}

    def close(_event=None):
        nonlocal closed
        closed = True
        app.server_catalog_window = None
        dialog.destroy()
        return 'break'

    def choose(_event=None, *, item_id=None):
        if item_id is None:
            item_id = next(iter(tree.selection()), '')
        item = visible.get(item_id)
        if item is not None and not app.is_running:
            close()
            app._select_server_item(item)
        return 'break'

    cancel = ctk.CTkButton(
        actions, text='取消', command=close, width=72, height=34, font=app._font(11, 'bold'),
        fg_color=colors['soft'], text_color=colors['text'], hover_color=colors['border'],
    )
    cancel.pack(side='left', padx=(0, 8))
    use = ctk.CTkButton(
        actions, text='选用', command=choose, width=84, height=34, font=app._font(11, 'bold'),
        fg_color=colors['teal'], hover_color=colors['teal_hover'], state='disabled',
    )
    use.pack(side='left')

    def sync_selection(_event=None):
        selected = tree.selection()
        item = visible.get(selected[0]) if selected else None
        use.configure(state='normal' if item is not None else 'disabled')
        if item is None:
            selected_name.pack_forget()
        else:
            selected_name.configure(text=item.name)
            selected_name.pack(fill='x', padx=16, pady=(5, 0), before=footer)

    def render(*_):
        previous = tree.selection()
        tree.delete(*tree.get_children())
        visible.clear()
        if catalog is not None:
            needle = search_text.get().strip().casefold()
            target = target_menu.get()
            for item in catalog.items:
                label = TARGETS[item.target]
                folder = catalog.categories.get(item.category_id, '未分类')
                if target in TARGETS.values() and label != target:
                    continue
                if needle and not any(needle in field.casefold()
                                      for field in (item.name, label, folder, item.version)):
                    continue
                visible[item.id] = item
                tree.insert('', 'end', iid=item.id, values=(item.name, label, folder, item.version or '—'))
            status.configure(text=f'{len(visible)} 个文件' if visible else '没有匹配的文件',
                             text_color=colors['muted'])
        if previous and previous[0] in visible:
            tree.selection_set(previous[0])
        sync_selection()

    def loaded(result, error):
        nonlocal catalog, loading
        # 网络回调可能迟于窗口关闭，不读取已销毁的控件。
        if closed:
            return
        loading = False
        refresh.configure(state='normal')
        if error:
            status.configure(text=str(error), text_color=colors['error_text'])
            return
        catalog = result
        render()

    def load():
        nonlocal catalog, loading
        if loading:
            return
        loading = True
        catalog = None
        render()
        refresh.configure(state='disabled')
        status.configure(text='正在读取服务器文件…', text_color=colors['muted'])
        app._load_server_catalog(loaded)

    def choose_row(event):
        return choose(item_id=tree.identify_row(event.y))

    search_text.trace_add('write', render)
    target_menu.configure(command=render)
    refresh.configure(command=load)
    tree.bind('<<TreeviewSelect>>', sync_selection)
    tree.bind('<Return>', choose)
    tree.bind('<Double-Button-1>', choose_row)
    dialog.bind('<Escape>', close)
    dialog.protocol('WM_DELETE_WINDOW', close)
    dialog.grab_set()
    search.focus_set()
    load()
    return dialog
