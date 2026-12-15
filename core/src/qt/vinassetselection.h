#ifndef VIN_QT_ASSETSELECTION_H
#define VIN_QT_ASSETSELECTION_H
#include <QComboBox>
#include <QString>

// Restore only an existing, exact asset name. Never add a missing asset.
inline int VinRestoreAssetSelection(QComboBox* box, const QString& name)
{
    const int index = name.isEmpty() ? 0 : box->findText(
        name, Qt::MatchExactly | Qt::MatchCaseSensitive);
    box->setCurrentIndex(index >= 0 ? index : 0);
    return index > 0 ? index : 0;
}
#endif
