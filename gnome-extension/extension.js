import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import Main from 'resource:///org/gnome/shell/ui/main.js';

export default class NetModSpeedExtension {
    enable() {
        this._item = new PanelMenu.Button(0.0, 'NetMod Network Speed');
        this._label = new St.Label({ text: '↓ 0 B/s  ↑ 0 B/s', y_align: 2, style_class: 'system-status-icon' });
        this._item.add_child(this._label);
        this._item.set_reactive(true);
        this._item.connect('button-press-event', () => {
            try {
                const app = Gio.DesktopAppInfo.new('netmod.desktop');
                if (app) app.launch([], null);
                else GLib.spawn_command_line_async('netmod');
            } catch (e) { log(`NetMod launch failed: ${e}`); }
            return Clutter.EVENT_STOP;
        });
        Main.panel.addToStatusArea('netmod-speed', this._item);
        this._last = this._readCounters();
        this._lastTime = GLib.get_monotonic_time();
        this._source = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
            const now = this._readCounters();
            if (this._last) {
                const elapsed = Math.max((GLib.get_monotonic_time() - this._lastTime) / 1000000, 0.001);
                const down = Math.max(0, (now.rx - this._last.rx) / elapsed);
                const up = Math.max(0, (now.tx - this._last.tx) / elapsed);
                this._label.text = `↓ ${this._fmt(down)}  ↑ ${this._fmt(up)}`;
            }
            this._last = now;
            this._lastTime = GLib.get_monotonic_time();
            return GLib.SOURCE_CONTINUE;
        });
    }
    _readCounters() {
        try {
            const [ok, bytes] = GLib.file_get_contents('/proc/net/dev');
            if (!ok) return {rx: 0, tx: 0};
            const lines = new TextDecoder().decode(bytes).trim().split('\n').slice(2);
            let rx = 0, tx = 0;
            for (const line of lines) {
                const parts = line.trim().split(/\s+/);
                if (parts.length >= 10 && !parts[0].startsWith('lo:')) {
                    rx += Number(parts[1]); tx += Number(parts[9]);
                }
            }
            return {rx, tx};
        } catch (e) { return {rx: 0, tx: 0}; }
    }
    _fmt(value) {
        const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
        let n = value, i = 0;
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
        return `${n.toFixed(1)} ${units[i]}`;
    }
    disable() {
        if (this._source) GLib.Source.remove(this._source);
        this._source = null;
        if (this._item) this._item.destroy();
        this._item = null;
    }
}
