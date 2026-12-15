#include "vinassetcombobox.h"
#include <QApplication>
#include <QStringListModel>
#include <QTest>
#include <iostream>
#include <stdexcept>

static int checks = 0;
static void check(bool ok, const char* text)
{
    if (!ok) throw std::runtime_error(text);
    ++checks;
    std::cout << "PASS: " << text << std::endl;
}
static QModelIndex find(QAbstractItemModel* model, const QString& name,
                        const QModelIndex& parent = QModelIndex())
{
    for (int row = 0; row < model->rowCount(parent); ++row) {
        auto index = model->index(row, 0, parent);
        if (index.data(AssetTableModel::AssetNameRole).toString() == name)
            return index;
        auto child = find(model, name, index);
        if (child.isValid()) return child;
    }
    return QModelIndex();
}
static VinAssetPickerView* open(VinAssetComboBox& box)
{
    box.showPopup();
    QApplication::processEvents();
    auto view = static_cast<VinAssetPickerView*>(box.findChild<QTreeView*>("vinAssetPickerTree"));
    if (!view) throw std::runtime_error("picker view missing");
    return view;
}
static void click(VinAssetPickerView* view, const QModelIndex& index)
{
    view->scrollTo(index);
    QApplication::processEvents();
    QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier,
                      view->visualRect(index).center());
    QApplication::processEvents();
}
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QApplication::setStyle("Fusion");
    try {
        QStringListModel source;
        source.setStringList({"", "ROOT", "ROOT/CHILD",
                              "ROOT/CHILD#one", "OTHER/LEAF"});
        VinAssetComboBox box;
        box.setModel(&source);
        box.setEditable(true);
        box.resize(400, 40);
        box.show();
        app.processEvents();
        int activations = 0;
        int activatedRow = -1;
        QObject::connect(&box, QOverload<int>::of(&QComboBox::activated),
                         [&](int row) { ++activations; activatedRow = row; });
        box.setCurrentIndex(1);
        auto view = open(box);
        check(box.model() == &source && box.count() == 5,
              "tree popup preserves the original flat selector model");
        auto root = find(view->model(), "ROOT");
        auto child = find(view->model(), "ROOT/CHILD");
        check(view->model()->parent(child) == root,
              "popup groups subassets under their parent");
        view->collapseAll();
        view->setCurrentIndex(root);
        QTest::keyClick(view, Qt::Key_Right);
        check(view->isExpanded(root),
              "keyboard expansion works without choosing the parent");
        QTest::keyClick(view, Qt::Key_Escape);
        check(box.currentIndex() == 1 && activations == 0,
              "cancelling preserves selection without activating an asset");

        view = open(box);
        auto leaf = find(view->model(), "ROOT/CHILD#one");
        click(view, leaf);
        check(box.currentIndex() == 3 && activatedRow == 3 &&
              box.currentText() == "ROOT/CHILD#one" && activations == 1,
              "nested asset click activates its exact original row");

        view = open(box);
        click(view, find(view->model(), "OTHER"));
        check(box.currentIndex() == 3 && activations == 1 &&
              box.findChild<QWidget*>("vinAssetPickerPopup")->isVisible(),
              "synthetic grouping folder cannot select or activate an asset");
        auto search = box.findChild<QLineEdit*>("vinAssetPickerSearch");
        search->setText("one");
        app.processEvents();
        check(view->model()->rowCount() == 1 &&
              find(view->model(), "ROOT/CHILD").isValid() && box.count() == 5,
              "popup search retains ancestor context without filtering the form model");
        click(view, find(view->model(), "ROOT/CHILD#one"));
        check(activatedRow == 3 && activations == 2,
              "filtered nested selection still activates the original row");

        source.setStringList({"", "ROOT", "ROOT/CHILD", "OTHER/LEAF"});
        view = open(box);
        check(!find(view->model(), "ROOT/CHILD#one").isValid() &&
              box.findText("ROOT/CHILD#one") == -1,
              "removed assets are not retained or invented");
        click(view, find(view->model(), "OTHER/LEAF"));
        check(box.currentIndex() == 3 && box.currentText() == "OTHER/LEAF",
              "asset beneath an unowned parent remains selectable");

        source.setStringList({"", "ROOT!", "ROOT/SUB"});
        view = open(box);
        click(view, find(view->model(), "ROOT!"));
        check(box.currentIndex() == 1 && box.currentText() == "ROOT!",
              "ownership-token identity is preserved exactly");
        check(box.completer() &&
              box.completer()->completionMode() == QCompleter::InlineCompletion,
              "editable selector uses inline completion rather than a second flat popup");
        box.hidePopup();
        std::cout << "CHECKS: " << checks << "\nFAILURES: 0\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "FAIL: " << error.what()
                  << "\nCHECKS: " << checks << "\nFAILURES: 1\n";
        return 1;
    }
}
