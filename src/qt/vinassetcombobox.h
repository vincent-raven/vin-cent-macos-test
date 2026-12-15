#ifndef VIN_QT_ASSETCOMBOBOX_H
#define VIN_QT_ASSETCOMBOBOX_H

#include "vinassettree.h"
#include <QComboBox>
#include <QCompleter>
#include <QGuiApplication>
#include <QIdentityProxyModel>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPointer>
#include <QScreen>
#include <QShowEvent>
#include <QSortFilterProxyModel>
#include <QTreeView>
#include <QVBoxLayout>
#include <functional>

// Adapt either name-only selector models or the wallet asset model.
class VinAssetPickerNames : public QIdentityProxyModel
{
public:
    explicit VinAssetPickerNames(QObject* parent) : QIdentityProxyModel(parent) {}
    QVariant data(const QModelIndex& index, int role) const override
    {
        const QModelIndex source = mapToSource(index);
        if (role == AssetTableModel::AssetNameRole) {
            const QVariant name = source.data(role);
            return name.isValid() ? name : source.data(Qt::DisplayRole);
        }
        return source.data(role);
    }
};

class VinAssetPickerView : public QTreeView
{
public:
    explicit VinAssetPickerView(QWidget* parent) : QTreeView(parent) {}
    std::function<void(const QModelIndex&)> choose;
    std::function<void()> cancel;
protected:
    void mouseReleaseEvent(QMouseEvent* event) override
    {
        const QModelIndex index = indexAt(event->pos());
        const bool rowBody = index.isValid() &&
            event->pos().x() >= visualRect(index).left();
        QTreeView::mouseReleaseEvent(event);
        if (event->button() == Qt::LeftButton && rowBody && choose)
            choose(index);
    }
    void keyPressEvent(QKeyEvent* event) override
    {
        if (event->key() == Qt::Key_Escape) {
            if (cancel) cancel();
            return;
        }
        if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
            if (choose) choose(currentIndex());
            return;
        }
        QTreeView::keyPressEvent(event);
    }
};

// The combobox model, row numbers and currentData roles remain unchanged.
// Only its popup presentation is hierarchical.
class VinAssetComboBox : public QComboBox
{
public:
    explicit VinAssetComboBox(QWidget* parent = nullptr) : QComboBox(parent) {}

    void showPopup() override
    {
        if (!model()) return;
        if (popup) delete popup.data();
        popup = new QWidget(this, Qt::Popup);
        popup->setObjectName("vinAssetPickerPopup");
        auto layout = new QVBoxLayout(popup);
        layout->setContentsMargins(10, 10, 10, 10);
        auto search = new QLineEdit(popup);
        search->setObjectName("vinAssetPickerSearch");
        search->setPlaceholderText(tr("Search assets"));
        layout->addWidget(search);

        auto names = new VinAssetPickerNames(popup);
        names->setSourceModel(model());
        auto filter = new QSortFilterProxyModel(popup);
        filter->setSourceModel(names);
        filter->setFilterRole(AssetTableModel::AssetNameRole);
        filter->setFilterCaseSensitivity(Qt::CaseInsensitive);
        auto tree = new VinAssetTree(popup);
        tree->setSourceModel(filter);
        auto view = new VinAssetPickerView(popup);
        view->setObjectName("vinAssetPickerTree");
        view->setHeaderHidden(true);
        view->setIndentation(22);
        view->setEditTriggers(QAbstractItemView::NoEditTriggers);
        view->setModel(tree);
        layout->addWidget(view, 1);

        QObject::connect(search, &QLineEdit::textChanged,
                         filter, &QSortFilterProxyModel::setFilterFixedString);
        QObject::connect(tree, &QAbstractItemModel::modelReset,
                         view, &QTreeView::expandAll);
        view->cancel = [this]() { hidePopup(); };
        view->choose = [this, tree, filter, names](const QModelIndex& index) {
            const QModelIndex flat = names->mapToSource(
                filter->mapToSource(tree->mapToSource(index)));
            if (!flat.isValid() || flat.parent().isValid() ||
                !(flat.flags() & Qt::ItemIsEnabled) ||
                !(flat.flags() & Qt::ItemIsSelectable))
                return;
            const int row = flat.row();
            const QString text = flat.data(Qt::DisplayRole).toString();
            hidePopup();
            setCurrentIndex(row);
            if (isEditable()) setEditText(text);
            Q_EMIT activated(row);
            Q_EMIT activated(text);
        };
        view->expandAll();
        const QModelIndex selected = tree->mapFromSource(
            filter->mapFromSource(names->mapFromSource(
                model()->index(currentIndex(), modelColumn()))));
        if (selected.isValid()) {
            view->setCurrentIndex(selected);
            view->scrollTo(selected);
        }

        popup->setStyleSheet(
            "QWidget#vinAssetPickerPopup {background:#121e30;"
            " border:1px solid #344963;}"
            "QLineEdit {background:#0b1220;color:#e8eef7;"
            " border:1px solid #344963;border-radius:5px;padding:8px;}"
            "QTreeView {background:#121e30;color:#e8eef7;border:none;}"
            "QTreeView::item {padding:6px;}"
            "QTreeView::item:selected {background:#234b52;color:#e8eef7;}");
        QPoint position = mapToGlobal(QPoint(0, height()));
        QScreen* screen = QGuiApplication::screenAt(position);
        if (!screen) screen = QGuiApplication::primaryScreen();
        const QRect area = screen->availableGeometry();
        const int width = qMin(qMax(this->width(), 360), area.width());
        const int height = qMin(360, area.height());
        position.setX(qBound(area.left(), position.x(),
                            area.right() - width + 1));
        if (position.y() + height > area.bottom() + 1)
            position.setY(mapToGlobal(QPoint(0, 0)).y() - height);
        position.setY(qBound(area.top(), position.y(),
                            area.bottom() - height + 1));
        popup->setGeometry(QRect(position, QSize(width, height)));
        popup->show();
        view->setFocus();
    }

    void hidePopup() override
    {
        if (popup) popup->hide();
        QComboBox::hidePopup();
    }

protected:
    void showEvent(QShowEvent* event) override
    {
        QComboBox::showEvent(event);
        if (completer())
            completer()->setCompletionMode(QCompleter::InlineCompletion);
    }

private:
    QPointer<QWidget> popup;
};
#endif
