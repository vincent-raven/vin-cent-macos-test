#include "vinassetselection.h"
#include <QApplication>
#include <QSortFilterProxyModel>
#include <QStringListModel>
#include <iostream>
#include <stdexcept>
static int checks = 0;
static void check(bool ok, const char* text)
{
    if (!ok) throw std::runtime_error(text);
    ++checks;
    std::cout << "PASS: " << text << std::endl;
}
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    try {
        QStringListModel source;
        source.setStringList({"", "QTASSETTEST", "ROOT/CHILD", "ROOT/CHILD#one"});
        QSortFilterProxyModel proxy;
        proxy.setSourceModel(&source);
        QComboBox box;
        box.setModel(&proxy);
        box.setEditable(true);
        check(VinRestoreAssetSelection(&box, "QTASSETTEST") > 0 &&
              box.currentText() == "QTASSETTEST",
              "confirmed root asset can be selected by exact name");
        const QString selected = box.currentText();
        source.setStringList({"", "ADDED", "QTASSETTEST", "ROOT/CHILD"});
        check(VinRestoreAssetSelection(&box, selected) == 2 &&
              box.currentText() == selected,
              "model refresh preserves selection despite a changed row number");
        check(VinRestoreAssetSelection(&box, "ROOT/CHILD") > 0 &&
              box.currentText() == "ROOT/CHILD",
              "subasset selection preserves its full canonical name");
        source.setStringList({"", "ROOT/CHILD#one", "QTASSETTEST"});
        check(VinRestoreAssetSelection(&box, "ROOT/CHILD#one") > 0 &&
              box.currentText() == "ROOT/CHILD#one",
              "unique asset selection preserves its full canonical name");
        const int count = box.count();
        check(VinRestoreAssetSelection(&box, "MISSING") == 0 &&
              box.currentIndex() == 0 && box.count() == count,
              "missing asset is not invented or substituted");
        check(VinRestoreAssetSelection(&box, "qtassettest") == 0,
              "case mismatch cannot silently select another asset");
        proxy.setFilterFixedString("ROOT");
        check(VinRestoreAssetSelection(&box, "QTASSETTEST") == 0,
              "filtered-out asset cannot be selected");
        proxy.setFilterFixedString("");
        source.setStringList({"", "QTASSETTEST!"});
        check(VinRestoreAssetSelection(&box, "QTASSETTEST!") == 1 &&
              VinRestoreAssetSelection(&box, "QTASSETTEST") == 0,
              "owner token and ordinary asset remain distinct");
        std::cout << "CHECKS: " << checks << "\nFAILURES: 0\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "FAIL: " << error.what()
                  << "\nCHECKS: " << checks << "\nFAILURES: 1\n";
        return 1;
    }
}
