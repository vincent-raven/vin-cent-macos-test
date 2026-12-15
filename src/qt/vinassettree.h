#ifndef VIN_QT_ASSETTREE_H
#define VIN_QT_ASSETTREE_H

#include "assettablemodel.h"
#include <QAbstractProxyModel>
#include <QMap>
#include <QPersistentModelIndex>
#include <QVector>
#include <memory>
#include <vector>

// Presentation only. Actual assets always map back to their source row.
// Missing ancestors are navigation groups, never spendable asset records.
class VinAssetTree : public QAbstractProxyModel
{
public:
    enum { GroupRole = Qt::UserRole + 714 };

    explicit VinAssetTree(QObject* parent = nullptr)
        : QAbstractProxyModel(parent) {}

    void setSourceModel(QAbstractItemModel* model) override
    {
        if (sourceModel())
            disconnect(sourceModel(), nullptr, this, nullptr);
        QAbstractProxyModel::setSourceModel(model);
        if (model) {
            connect(model, &QAbstractItemModel::modelReset,
                    this, [this]() { rebuild(); });
            connect(model, &QAbstractItemModel::layoutChanged,
                    this, [this]() { rebuild(); });
            connect(model, &QAbstractItemModel::dataChanged,
                    this, [this]() { rebuild(); });
            connect(model, &QAbstractItemModel::rowsInserted,
                    this, [this]() { rebuild(); });
            connect(model, &QAbstractItemModel::rowsRemoved,
                    this, [this]() { rebuild(); });
        }
        rebuild();
    }

    QModelIndex mapToSource(const QModelIndex& index) const override
    {
        if (!index.isValid() || index.model() != this)
            return QModelIndex();
        return static_cast<Node*>(index.internalPointer())->source;
    }

    QModelIndex mapFromSource(const QModelIndex& index) const override
    {
        if (!index.isValid() || index.model() != sourceModel())
            return QModelIndex();
        const QString name = index.data(AssetTableModel::AssetNameRole).toString();
        Node* node = nodes.value(name, nullptr);
        return node && node->source.isValid() ? nodeIndex(node) : QModelIndex();
    }

    QModelIndex index(int row, int column,
                      const QModelIndex& parent = QModelIndex()) const override
    {
        if (row < 0 || column != 0 ||
            (parent.isValid() && (parent.model() != this || parent.column() != 0)))
            return QModelIndex();
        Node* p = parent.isValid()
            ? static_cast<Node*>(parent.internalPointer())
            : const_cast<Node*>(&root);
        if (row >= p->children.size())
            return QModelIndex();
        return createIndex(row, column, p->children[row]);
    }

    QModelIndex parent(const QModelIndex& index) const override
    {
        if (!index.isValid() || index.model() != this)
            return QModelIndex();
        return nodeIndex(static_cast<Node*>(index.internalPointer())->parent);
    }

    int rowCount(const QModelIndex& parent = QModelIndex()) const override
    {
        if (parent.isValid() && (parent.model() != this || parent.column() != 0))
            return 0;
        const Node* p = parent.isValid()
            ? static_cast<Node*>(parent.internalPointer()) : &root;
        return p->children.size();
    }

    bool hasChildren(const QModelIndex& parent = QModelIndex()) const override
    {
        return rowCount(parent) > 0;
    }

    int columnCount(const QModelIndex& = QModelIndex()) const override
    {
        return 1;
    }

    QVariant data(const QModelIndex& index,
                  int role = Qt::DisplayRole) const override
    {
        if (!index.isValid() || index.model() != this)
            return QVariant();
        const Node* node = static_cast<Node*>(index.internalPointer());
        if (role == GroupRole)
            return !node->source.isValid();
        if (node->source.isValid())
            return node->source.data(role);
        if (role == Qt::DisplayRole || role == AssetTableModel::AssetNameRole)
            return node->name;
        if (role == Qt::ToolTipRole)
            return QStringLiteral("Asset group: ") + node->name;
        if (role == AssetTableModel::AdministratorRole)
            return false;
        return QVariant();
    }

    Qt::ItemFlags flags(const QModelIndex& index) const override
    {
        const QModelIndex source = mapToSource(index);
        if (source.isValid())
            return source.flags() & ~(Qt::ItemIsEditable | Qt::ItemNeverHasChildren);
        return index.isValid() ? Qt::ItemFlags(Qt::ItemIsEnabled)
                               : Qt::NoItemFlags;
    }

    QVariant headerData(int section, Qt::Orientation orientation,
                        int role = Qt::DisplayRole) const override
    {
        return sourceModel()
            ? sourceModel()->headerData(section, orientation, role)
            : QVariant();
    }

private:
    struct Node {
        QString name;
        Node* parent = nullptr;
        QVector<Node*> children;
        QPersistentModelIndex source;
    };
    Node root;
    QMap<QString, Node*> nodes;
    std::vector<std::unique_ptr<Node>> storage;

    static QString parentName(const QString& name)
    {
        if (name.endsWith(QLatin1Char('!')))
            return name.left(name.size() - 1);
        // Keep qualifier roots beginning with '#' intact.
        for (const char separator : {'#', '~', '^'}) {
            const int position = name.indexOf(QLatin1Char(separator), 1);
            if (position > 0)
                return name.left(position);
        }
        const int slash = name.lastIndexOf(QLatin1Char('/'));
        return slash > 0 ? name.left(slash) : QString();
    }

    Node* ensure(const QString& name)
    {
        if (name.isEmpty())
            return &root;
        if (nodes.contains(name))
            return nodes.value(name);
        Node* p = ensure(parentName(name));
        storage.emplace_back(new Node);
        Node* node = storage.back().get();
        node->name = name;
        node->parent = p;
        p->children.append(node);
        nodes.insert(name, node);
        return node;
    }

    QModelIndex nodeIndex(Node* node) const
    {
        if (!node || node == &root || !node->parent)
            return QModelIndex();
        return createIndex(node->parent->children.indexOf(node), 0, node);
    }

    void rebuild()
    {
        beginResetModel();
        root.children.clear();
        nodes.clear();
        storage.clear();
        if (sourceModel()) {
            for (int row = 0; row < sourceModel()->rowCount(); ++row) {
                const QModelIndex source = sourceModel()->index(row, 0);
                const QString name =
                    source.data(AssetTableModel::AssetNameRole).toString();
                if (!name.isEmpty())
                    ensure(name)->source = source;
            }
        }
        endResetModel();
    }
};
#endif
