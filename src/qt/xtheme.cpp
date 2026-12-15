// Copyright (c) 2026 The X Coin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "xtheme.h"

#include <QFile>
#include <QWidget>

QString XPageStyleSheet()
{
    QFile f(":/darkstyle/xpages");
    if (f.open(QFile::ReadOnly))
        return QString::fromUtf8(f.readAll());
    return QString::fromLatin1(
        "QWidget { background: #0b1220; color: #e8eef7; }"
        "QLabel#xhero { color: #e8eef7; font-size: 40px; font-weight: 800; letter-spacing: 8px; }"
        "QLabel#xtag { color: #a9bad0; font-size: 13px; }"
        "QLabel#xsection { color: #e8eef7; font-size: 12px; font-weight: 800; letter-spacing: 3px; margin-top: 8px; }"
        "QLabel#xcard { background: #121e30; border: 1px solid #26374d; padding: 14px; color: #d5e1ef; font-size: 13px; }"
        "QLabel#xbalance { background: #121e30; border: 1px solid #e8eef7; padding: 18px; color: #e8eef7; font-size: 22px; font-weight: 700; }"
        "QLabel#xlotteryok { background: #121e30; border: 1px solid #e8eef7; padding: 16px; color: #e8eef7; font-size: 13px; }"
        "QLabel#xlotteryno { background: #121e30; border: 1px solid #344963; padding: 16px; color: #a9bad0; font-size: 13px; }"
        "QLabel#xlinked { background: #121e30; border: 1px solid #e8eef7; padding: 16px; color: #e8eef7; font-size: 13px; }"
        "QLabel#xunlinked { background: #121e30; border: 1px solid #344963; padding: 16px; color: #a9bad0; font-size: 13px; }"
        "QLabel#xrelease { background: #121e30; border: 1px solid #e8eef7; padding: 16px; color: #e8eef7; font-size: 13px; }"
        "QLabel#xhint { color: #8195af; font-size: 13px; }"
        "QLabel#xversion { color: #a9bad0; font-size: 12px; }"
        "QLabel#xstatuserr { color: #fca5a5; font-size: 12px; }"
        "QLabel#xaddr { background: #121e30; border: 1px solid #e8eef7; padding: 18px; font-size: 16px; font-family: monospace; color: #e8eef7; }"
        "QPushButton#xprimary { background: #e8eef7; color: #0b1220; border: none; padding: 10px 22px; font-weight: 700; font-size: 14px; }"
        "QPushButton#xprimary:hover { background: #d5e1ef; }"
        "QPushButton#xprimary:disabled { background: #26374d; color: #8195af; }"
        "QPushButton#xghost { background: #0b1220; color: #e8eef7; border: 1px solid #47617e; padding: 10px 18px; font-weight: 600; }"
        "QPushButton#xghost:hover { border-color: #e8eef7; }"
        "QCheckBox#xcheck { color: #a9bad0; font-size: 13px; spacing: 8px; }"
        "QCheckBox#xcheck:hover { color: #e8eef7; }"
        "QCheckBox#xcheck::indicator { width: 16px; height: 16px; border: 1px solid #47617e; background: #0b1220; }"
        "QCheckBox#xcheck::indicator:checked { background: #e8eef7; border-color: #e8eef7; }"
        "QLineEdit, QComboBox, QPlainTextEdit, QSpinBox { background: #121e30; color: #e8eef7; border: 1px solid #344963; padding: 10px 12px; min-height: 22px; selection-background-color: #e8eef7; selection-color: #0b1220; }"
        "QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus { border-color: #e8eef7; }"
        "QComboBox::drop-down { border: none; width: 22px; background: #121e30; }"
        "QComboBox QAbstractItemView { background: #0b1220; color: #e8eef7; selection-background-color: #e8eef7; selection-color: #0b1220; border: 1px solid #e8eef7; outline: 0; }"
        "QComboBox QAbstractItemView::item { min-height: 28px; padding: 6px 12px; }"
        "QTableWidget { background: #0b1220; color: #e8eef7; gridline-color: #26374d; border: 1px solid #26374d; }"
        "QTableWidget::item:selected { background: #e8eef7; color: #0b1220; }"
        "QHeaderView::section { background: #121e30; color: #a9bad0; border: none; padding: 8px; font-weight: 700; }");
}

void ApplyXPageTheme(QWidget* widget)
{
    if (widget)
        widget->setStyleSheet(XPageStyleSheet());
}

QString XNavStyleSheet()
{
    return QString::fromLatin1(
        "QWidget#xnavWrap { background: #0b1220; }"
        "QTreeWidget#xnav { background: #0b1220; color: #e8eef7; border: none; outline: none; font-size: 13px; }"
        "QTreeWidget#xnav::item { padding: 7px 10px; }"
        "QTreeWidget#xnav::item:hover { background: #17283c; }"
        "QTreeWidget#xnav::item:selected { background: #234b52; color: #76e3d5; }"
        "QTreeWidget#xnav::branch { background: #0b1220; }"
        "QLabel#xnavBrand { background: transparent; }");
}
