#include "vinassettree.h"
#include <QCoreApplication>
#include <QSortFilterProxyModel>
#include <QStandardItemModel>
#include <iostream>
#include <stdexcept>

static int checks = 0;
static void check(bool ok, const char* message)
{
    if (!ok)
        throw std::runtime_error(message);
    ++checks;
    std::cout << "PASS: " << message << std::endl;
}

static QStandardItem* asset(const QString& name, int quantity, bool admin = false)
{
    auto item = new QStandardItem(name);
    item->setData(name, AssetTableModel::AssetNameRole);
    item->setData(quantity, AssetTableModel::AmountRole);
    item->setData(QString::number(quantity), AssetTableModel::FormattedAmountRole);
    item->setData(admin, AssetTableModel::AdministratorRole);
    return item;
}

static QModelIndex find(const VinAssetTree& tree, const QString& name,
                        const QModelIndex& parent = QModelIndex())
{
    for (int row = 0; row < tree.rowCount(parent); ++row) {
        const QModelIndex index = tree.index(row, 0, parent);
        if (index.data(AssetTableModel::AssetNameRole).toString() == name)
            return index;
        const QModelIndex child = find(tree, name, index);
        if (child.isValid())
            return child;
    }
    return QModelIndex();
}

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    try {
        QStandardItemModel source;
        source.appendRow(asset("ALPHA", 10, true));
        source.appendRow(asset("ALPHA/CHILD", 4));
        source.appendRow(asset("ALPHA/CHILD#one", 1));
        source.appendRow(asset("MISSING/DEEP/LEAF", 7));
        source.appendRow(asset("ALPHA!", 1, true));
        source.appendRow(asset("#QUAL/SUB", 1));

        VinAssetTree tree;
        tree.setSourceModel(&source);
        check(tree.rowCount() == 3,
              "assets group beneath their three distinct roots");
        const auto child = find(tree, "ALPHA/CHILD");
        check(tree.parent(child) == find(tree, "ALPHA"),
              "subasset belongs to its actual parent");
        check(tree.parent(find(tree, "ALPHA/CHILD#one")) == child,
              "unique asset belongs to its subasset parent");
        const auto missing = find(tree, "MISSING");
        check(missing.data(VinAssetTree::GroupRole).toBool() &&
              !tree.mapToSource(missing).isValid() &&
              !(tree.flags(missing) & Qt::ItemIsSelectable) &&
              !missing.data(AssetTableModel::AdministratorRole).toBool(),
              "missing parents are non-actionable navigation groups");
        check(find(tree, "MISSING/DEEP").isValid() &&
              tree.parent(find(tree, "MISSING/DEEP/LEAF")) ==
                  find(tree, "MISSING/DEEP"),
              "multiple missing ancestor levels remain expandable");
        check(tree.mapToSource(child) == source.index(1, 0) &&
              tree.mapFromSource(source.index(1, 0)) == child,
              "asset actions map to the exact original source row");
        check(child.data(AssetTableModel::AmountRole).toInt() == 4 &&
              child.data(AssetTableModel::FormattedAmountRole).toString() == "4" &&
              find(tree, "ALPHA").data(AssetTableModel::AdministratorRole).toBool(),
              "quantities and administrator permissions remain unchanged");
        check(tree.parent(find(tree, "ALPHA!")) == find(tree, "ALPHA") &&
              tree.mapToSource(find(tree, "ALPHA!")) == source.index(4, 0),
              "owner tokens retain their exact asset identity");
        check(tree.parent(find(tree, "#QUAL/SUB")) == find(tree, "#QUAL"),
              "qualifier prefixes remain intact");

        source.item(1)->setData(9, AssetTableModel::AmountRole);
        check(find(tree, "ALPHA/CHILD").data(
                  AssetTableModel::AmountRole).toInt() == 9,
              "source balance changes refresh the tree");

        QSortFilterProxyModel filter;
        filter.setSourceModel(&source);
        filter.setFilterRole(AssetTableModel::AssetNameRole);
        filter.setFilterFixedString("ALPHA/CHILD#one");
        VinAssetTree filtered;
        filtered.setSourceModel(&filter);
        const auto filteredLeaf = find(filtered, "ALPHA/CHILD#one");
        check(filtered.rowCount() == 1 &&
              find(filtered, "ALPHA/CHILD").isValid() &&
              filter.mapToSource(filtered.mapToSource(filteredLeaf)) ==
                  source.index(2, 0),
              "search retains ancestor context and exact action mapping");

        source.removeRow(2);
        check(!find(tree, "ALPHA/CHILD#one").isValid() &&
              filtered.rowCount() == 0,
              "removed assets and empty filtered results disappear");
        std::cout << "CHECKS: " << checks << "\nFAILURES: 0\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "FAIL: " << error.what()
                  << "\nCHECKS: " << checks << "\nFAILURES: 1\n";
        return 1;
    }
}
