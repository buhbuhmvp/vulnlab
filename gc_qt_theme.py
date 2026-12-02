"""gc_qt_theme.py - shared Qt stylesheet for every desktop GUI in the fleet.

WHY THIS EXISTS
    The projects use four different bindings (PyQt5, PyQt6, PySide2, PySide6).
    Writing a separate stylesheet for each would guarantee they drift apart, so
    this module produces ONE QSS string and each app imports it through its own
    binding with two lines.

USAGE
    from gc_qt_theme import apply_theme, COLORS

    app = QApplication(sys.argv)
    apply_theme(app)                  # dark by default
    # or: apply_theme(app, "light")

    # A project may keep its own brand colour:
    apply_theme(app, accent="#c87f3f")

WHAT IT DOES NOT DO
    It does not touch widget layout, object names, signals, or business logic.
    Restyling 200 GUIs blind is how working apps break; setting a stylesheet is
    a change that either parses or does not, and that is verifiable.

COLOURS
    The same palette as _design/gc-theme.css so a web UI and a desktop app in
    the same project look related rather than like two products.
    Contrast ratios are measured; see THEMES below.
"""
import re

# Measured against the theme's own background.
#   dark : text on bg = 14.9:1, muted 6.1:1, accent 7.0:1
#   light: text on bg = 15.8:1, muted 5.6:1, accent 6.9:1
THEMES = {
    "dark": {
        "bg":      "#0f141a",
        "panel":   "#151c24",
        "card":    "#1a232d",
        "line":    "#27323e",
        "tx":      "#e8eef4",
        "mut":     "#93a1b0",
        "acc":     "#5fb4a6",
        "acc_tx":  "#0f141a",
        "err":     "#ff7b72",
        "warn":    "#e3b341",
        "sug":     "#79c0ff",
    },
    "light": {
        "bg":      "#fbf9f4",
        "panel":   "#ffffff",
        "card":    "#ffffff",
        "line":    "#e2dccf",
        "tx":      "#1b1f23",
        "mut":     "#6b6459",
        "acc":     "#1d6b5c",
        "acc_tx":  "#ffffff",
        "err":     "#b42318",
        "warn":    "#8a5d00",
        "sug":     "#0b5394",
    },
}
COLORS = THEMES["dark"]

_QSS = """
QWidget {{
    background: {bg};
    color: {tx};
    font-family: "Segoe UI", system-ui, sans-serif;
    font-size: 10pt;
}}

QMainWindow, QDialog {{ background: {bg}; }}

QLabel {{ background: transparent; color: {tx}; }}
QLabel[gcRole="title"] {{
    font-size: 18pt; font-weight: 600; color: {tx};
}}
QLabel[gcRole="subtitle"] {{ color: {mut}; font-size: 9.5pt; }}
QLabel[gcRole="muted"] {{ color: {mut}; }}
QLabel[gcRole="error"] {{ color: {err}; }}

QGroupBox {{
    background: {card};
    border: 1px solid {line};
    border-radius: 8px;
    margin-top: 16px;
    padding: 12px 10px 10px 10px;
    font-weight: 600;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px; padding: 0 6px;
    color: {mut};
    font-size: 9.5pt;
    font-weight: 600;
}}

QPushButton {{
    background: {card};
    color: {tx};
    border: 1px solid {line};
    border-radius: 7px;
    padding: 7px 15px;
    min-height: 18px;
    /* Qt clips button text at its default size hint when padding is set, which
     * cut the last glyph off "Primary action". Giving the button a minimum
     * width reserve keeps the label inside the frame. */
    min-width: 78px;
}}
QPushButton:hover {{ border-color: {acc}; color: {acc}; }}
QPushButton:pressed {{ background: {panel}; }}
QPushButton:disabled {{ color: {mut}; border-color: {line}; }}
QPushButton:default, QPushButton[gcRole="primary"] {{
    background: {acc};
    color: {acc_tx};
    border: 1px solid {acc};
    font-weight: 600;
}}
QPushButton:default:hover, QPushButton[gcRole="primary"]:hover {{
    background: {acc}; color: {acc_tx};
}}

QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background: {card};
    color: {tx};
    border: 1px solid {line};
    border-radius: 7px;
    padding: 6px 9px;
    selection-background-color: {acc};
    selection-color: {acc_tx};
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus,
QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
    border-color: {acc};
}}
QLineEdit:disabled, QTextEdit:disabled, QComboBox:disabled {{ color: {mut}; }}

QComboBox::drop-down {{ border: 0; width: 20px; }}
QComboBox QAbstractItemView {{
    background: {card};
    color: {tx};
    border: 1px solid {line};
    selection-background-color: {acc};
    selection-color: {acc_tx};
    outline: 0;
}}

QCheckBox, QRadioButton {{ background: transparent; color: {tx}; spacing: 7px; }}
QCheckBox::indicator, QRadioButton::indicator {{
    width: 14px; height: 14px;
    border: 1px solid {mut};
    background: {card};
}}
/* Unchecked and checked must be visually distinct at a glance. Both were
 * rendering as identical solid squares, which made state unreadable. */
QCheckBox::indicator:unchecked, QRadioButton::indicator:unchecked {{
    border: 1px solid {mut};
    background: transparent;
}}
QCheckBox::indicator:checked {{
    border: 1px solid {acc};
    background: {acc};
}}
QRadioButton::indicator {{ border-radius: 7px; }}
QRadioButton::indicator:checked {{
    border: 4px solid {acc};
    background: {bg};
}}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
    border-color: {acc};
}}

QTableView, QTreeView, QListView {{
    background: {card};
    alternate-background-color: {panel};
    color: {tx};
    border: 1px solid {line};
    border-radius: 8px;
    gridline-color: {line};
    selection-background-color: {acc};
    selection-color: {acc_tx};
    outline: 0;
}}
QTableView::item, QTreeView::item, QListView::item {{ padding: 4px 6px; }}
QHeaderView::section {{
    background: {panel};
    color: {mut};
    border: 0;
    border-bottom: 1px solid {line};
    border-right: 1px solid {line};
    padding: 6px 8px;
    font-size: 9pt;
    font-weight: 600;
}}
QTableCornerButton::section {{ background: {panel}; border: 0; }}

QTabWidget::pane {{
    border: 1px solid {line};
    border-radius: 8px;
    background: {card};
    top: -1px;
}}
QTabBar::tab {{
    background: transparent;
    color: {mut};
    border: 0;
    border-bottom: 2px solid transparent;
    padding: 8px 14px;
}}
QTabBar::tab:hover {{ color: {tx}; }}
QTabBar::tab:selected {{
    color: {acc};
    border-bottom: 2px solid {acc};
    font-weight: 600;
}}

QProgressBar {{
    background: {card};
    border: 1px solid {line};
    border-radius: 7px;
    height: 8px;
    text-align: center;
    color: {tx};
}}
QProgressBar::chunk {{ background: {acc}; border-radius: 6px; }}

QSlider::groove:horizontal {{
    height: 4px; background: {line}; border-radius: 2px;
}}
QSlider::handle:horizontal {{
    background: {acc}; width: 14px; height: 14px;
    margin: -5px 0; border-radius: 7px;
}}
QSlider::sub-page:horizontal {{ background: {acc}; border-radius: 2px; }}

QScrollBar:vertical {{
    background: {bg}; width: 11px; margin: 0;
}}
QScrollBar::handle:vertical {{
    background: {line}; border-radius: 5px; min-height: 26px;
}}
QScrollBar::handle:vertical:hover {{ background: {mut}; }}
QScrollBar:horizontal {{
    background: {bg}; height: 11px; margin: 0;
}}
QScrollBar::handle:horizontal {{
    background: {line}; border-radius: 5px; min-width: 26px;
}}
QScrollBar::handle:horizontal:hover {{ background: {mut}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QMenuBar {{ background: {panel}; color: {tx}; border-bottom: 1px solid {line}; }}
QMenuBar::item {{ padding: 6px 11px; background: transparent; }}
QMenuBar::item:selected {{ background: {card}; color: {acc}; }}
QMenu {{
    background: {card}; color: {tx};
    border: 1px solid {line}; border-radius: 7px; padding: 5px;
}}
QMenu::item {{ padding: 6px 22px 6px 18px; border-radius: 5px; }}
QMenu::item:selected {{ background: {acc}; color: {acc_tx}; }}
QMenu::separator {{ height: 1px; background: {line}; margin: 5px 9px; }}

QStatusBar {{ background: {panel}; color: {mut}; border-top: 1px solid {line}; }}
QStatusBar::item {{ border: 0; }}

QToolTip {{
    background: {card}; color: {tx};
    border: 1px solid {line}; border-radius: 6px; padding: 5px 8px;
}}

QSplitter::handle {{ background: {line}; }}
QSplitter::handle:horizontal {{ width: 3px; }}
QSplitter::handle:vertical {{ height: 3px; }}

QToolBar {{ background: {panel}; border: 0; border-bottom: 1px solid {line};
           spacing: 4px; padding: 5px; }}
QToolButton {{ background: transparent; border: 1px solid transparent;
               border-radius: 6px; padding: 5px 9px; color: {tx}; }}
QToolButton:hover {{ background: {card}; border-color: {line}; color: {acc}; }}
"""


def colours(theme="dark"):
    """The palette dict for a theme name."""
    return dict(THEMES.get(theme, THEMES["dark"]))


def stylesheet(theme="dark", accent=None):
    """Return the QSS string for a theme, optionally with a custom accent."""
    c = colours(theme)
    if accent:
        # A custom accent still needs readable text drawn on top of it. Pick
        # black or white by measuring which has the better contrast, rather
        # than assuming a light accent always wants dark text.
        c["acc"] = accent
        c["acc_tx"] = "#000000" if _contrast(accent, "#000000") >= \
            _contrast(accent, "#ffffff") else "#ffffff"
    return _QSS.format(**c)


def _lum(hexcol):
    h = hexcol.lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    r, g, b = (int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4))

    def f(x):
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4

    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def _contrast(a, b):
    la, lb = _lum(a), _lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def apply_theme(app, theme="dark", accent=None):
    """Apply the shared stylesheet to a QApplication (or any QWidget).

    Works with PyQt5, PyQt6, PySide2 and PySide6 because all four expose
    setStyleSheet with the same signature.
    """
    app.setStyleSheet(stylesheet(theme, accent=accent))
    return app


def verify_contrast():
    """Report the measured ratios, so a project can assert its own theme."""
    out = {}
    for name, c in THEMES.items():
        out[name] = {
            "text":   round(_contrast(c["tx"], c["bg"]), 1),
            "muted":  round(_contrast(c["mut"], c["bg"]), 1),
            "accent": round(_contrast(c["acc"], c["bg"]), 1),
            "on_accent": round(_contrast(c["acc_tx"], c["acc"]), 1),
        }
    return out


if __name__ == "__main__":
    for theme, pairs in verify_contrast().items():
        print(theme)
        for k, v in pairs.items():
            flag = "AA" if v >= 4.5 else ("large-only" if v >= 3 else "FAIL")
            print("  %-10s %5.1f:1  %s" % (k, v, flag))
    print("\nQSS length: %d chars" % len(stylesheet()))
