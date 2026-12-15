#ifndef VIN_QT_ASSETFORMSTYLE_H
#define VIN_QT_ASSETFORMSTYLE_H
#include <QAbstractButton>
#include <QBoxLayout>
#include <QColor>
#include <QEvent>
#include <QFrame>
#include <QLabel>
#include <QLayout>
#include <QObject>
#include <QPalette>
#include <QRegularExpression>
#include <QStackedWidget>
#include <QTextBrowser>
#include <QWidget>

class VinAssetFormStyler : public QObject
{
public:
    explicit VinAssetFormStyler(QWidget* form) : QObject(form), form(form)
    {
        form->installEventFilter(this);
    }
protected:
    bool eventFilter(QObject* object, QEvent* event) override
    {
        if (object == form && event->type() == QEvent::Show && !applied) {
            applied = true;
            apply();
        }
        return QObject::eventFilter(object, event);
    }
private:
    QWidget* form;
    bool applied = false;

    static bool semantic(const QString& css)
    {
        if (css.contains(QRegularExpression("\\b(red|green|orange)\\b",
                QRegularExpression::CaseInsensitiveOption)))
            return true;
        auto matches = QRegularExpression("#[0-9a-fA-F]{6}").globalMatch(css);
        while (matches.hasNext()) {
            const QColor color(matches.next().captured());
            if (color.red() > 160 &&
                color.red() > color.green() * 1.2 &&
                color.red() > color.blue() * 1.2)
                return true;
        }
        return false;
    }

    void apply()
    {
        form->setProperty("vinAssetForm", true);
        QPalette palette = form->palette();
        palette.setColor(QPalette::Window, QColor("#0b1220"));
        palette.setColor(QPalette::WindowText, QColor("#e8eef7"));
        palette.setColor(QPalette::Base, QColor("#0b1220"));
        palette.setColor(QPalette::Text, QColor("#e8eef7"));
        palette.setColor(QPalette::Button, QColor("#17283c"));
        palette.setColor(QPalette::ButtonText, QColor("#e8eef7"));
        palette.setColor(QPalette::Highlight, QColor("#234b52"));
        palette.setColor(QPalette::HighlightedText, QColor("#e8eef7"));
        form->setPalette(palette);

        const QStringList cards = {
            "frameAssetData", "frameCoinControl", "frameAssetControl",
            "frameFee", "frame", "frame_2", "frame_3", "SendCoins",
            "SendCoins_UnauthenticatedPaymentRequest",
            "SendCoins_AuthenticatedPaymentRequest"
        };
        const QStringList sections = {
            "labelReissueAsset", "currentDataLabel", "reissueAssetDataLabel",
            "labelFeeHeadline", "labelCoinControlFeatures",
            "labelAssetControlFeatures"
        };
        const QStringList primary = {
            "createAssetButton", "reissueAssetButton", "sendButton"
        };
        for (QWidget* widget : form->findChildren<QWidget*>()) {
            if (!semantic(widget->styleSheet()))
                widget->setStyleSheet(QString());
            const QString name = widget->objectName();
            if (cards.contains(name)) {
                widget->setProperty("vinCard", true);
                widget->setGraphicsEffect(nullptr);
                widget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
                if (widget->layout()) {
                    widget->layout()->setContentsMargins(18, 16, 18, 16);
                    widget->layout()->setSpacing(14);
                }
            }
            if (sections.contains(name))
                widget->setProperty("vinSection", true);
            if (primary.contains(name))
                widget->setProperty("vinPrimary", true);
            if (auto browser = qobject_cast<QTextBrowser*>(widget)) {
                browser->setMinimumHeight(140);
                browser->setMaximumHeight(260);
            }
        }
        if (form->layout() && !qobject_cast<QStackedWidget*>(form)) {
            form->layout()->setContentsMargins(24, 20, 24, 20);
            form->layout()->setSpacing(16);
        }
        for (const QString& name : {
                QString("verticalLayout_5"), QString("verticalLayout_3"),
                QString("verticalLayout_10")}) {
            if (QLayout* layout = form->findChild<QLayout*>(name)) {
                if (layout->parent() == form->layout() ||
                    name == "verticalLayout_10") {
                    layout->setContentsMargins(0, 0, 0, 0);
                    layout->setSpacing(16);
                }
            }
        }
        QString title;
        if (form->objectName() == "CreateAssetDialog") title = tr("Create assets");
        if (form->objectName() == "AssetsDialog") title = tr("Transfer assets");
        if (form->objectName() == "ReissueAssetDialog") title = tr("Manage assets");
        if (!title.isEmpty()) {
            if (auto layout = qobject_cast<QVBoxLayout*>(form->layout())) {
                auto label = new QLabel(title, form);
                label->setProperty("vinHero", true);
                layout->insertWidget(0, label);
            }
        }

        form->setStyleSheet(
            "QWidget[vinAssetForm=\"true\"] {background:#0b1220;color:#e8eef7;}"
            "QWidget[vinAssetForm=\"true\"] QWidget {background:transparent;"
            " color:#e8eef7;font-family:'Sans Serif';font-size:14px;}"
            "QWidget[vinAssetForm=\"true\"] QLabel {background:transparent;"
            " color:#a9bad0;font-weight:400;}"
            "QWidget[vinAssetForm=\"true\"] QLabel[vinHero=\"true\"] {"
            " color:#e8eef7;font-size:25px;font-weight:600;padding:0 0 8px 0;}"
            "QWidget[vinAssetForm=\"true\"] QLabel[vinSection=\"true\"] {"
            " color:#e8eef7;font-size:17px;font-weight:600;}"
            "QWidget[vinAssetForm=\"true\"] QFrame[vinCard=\"true\"] {"
            " background:#121e30;border:1px solid #26374d;border-radius:10px;}"
            "QWidget[vinAssetForm=\"true\"] QLineEdit,"
            "QWidget[vinAssetForm=\"true\"] QComboBox,"
            "QWidget[vinAssetForm=\"true\"] QAbstractSpinBox {"
            " background:#0b1220;color:#e8eef7;border:1px solid #344963;"
            " border-radius:6px;min-height:24px;padding:8px 10px;"
            " selection-background-color:#234b52;}"
            "QWidget[vinAssetForm=\"true\"] QLineEdit:focus,"
            "QWidget[vinAssetForm=\"true\"] QComboBox:focus,"
            "QWidget[vinAssetForm=\"true\"] QAbstractSpinBox:focus {border-color:#4ed6c5;}"
            "QWidget[vinAssetForm=\"true\"] QAbstractSpinBox QLineEdit {"
            " background:transparent;border:none;padding:0;min-height:0;}"
            "QWidget[vinAssetForm=\"true\"] QComboBox::drop-down {width:26px;border:none;}"
            "QWidget[vinAssetForm=\"true\"] QPushButton,"
            "QWidget[vinAssetForm=\"true\"] QToolButton {"
            " background:#17283c;color:#e8eef7;border:1px solid #344963;"
            " border-radius:6px;padding:9px 14px;font-weight:500;}"
            "QWidget[vinAssetForm=\"true\"] QPushButton:hover,"
            "QWidget[vinAssetForm=\"true\"] QToolButton:hover {border-color:#4ed6c5;}"
            "QWidget[vinAssetForm=\"true\"] QPushButton[vinPrimary=\"true\"] {"
            " background:#4ed6c5;color:#0b1220;border-color:#4ed6c5;font-weight:600;}"
            "QWidget[vinAssetForm=\"true\"] QPushButton:disabled {"
            " background:#26374d;color:#8195af;border-color:#26374d;}"
            "QWidget[vinAssetForm=\"true\"] QCheckBox,"
            "QWidget[vinAssetForm=\"true\"] QRadioButton {spacing:8px;padding:4px 0;}"
            "QWidget[vinAssetForm=\"true\"] QCheckBox::indicator,"
            "QWidget[vinAssetForm=\"true\"] QRadioButton::indicator {width:18px;height:18px;}"
            "QWidget[vinAssetForm=\"true\"] QTextBrowser {"
            " background:#0b1220;color:#d5e1ef;border:1px solid #26374d;"
            " border-radius:6px;padding:12px;font-size:14px;}"
            "QWidget[vinAssetForm=\"true\"] QScrollArea {border:none;}"
        );
    }
};

inline void VinInstallAssetFormStyle(QWidget* form)
{
    new VinAssetFormStyler(form);
}
#endif
