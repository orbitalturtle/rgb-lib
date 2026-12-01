//! Add the tables of offline payments: the profiles the wallet has published, the scan position
//! and the payments found on chain.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(OfflineProfile::Table)
                    .if_not_exists()
                    .col(pk_auto(OfflineProfile::Idx))
                    .col(string_uniq(OfflineProfile::Profile))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(OfflineScan::Table)
                    .if_not_exists()
                    .col(pk_auto(OfflineScan::Idx))
                    .col(big_unsigned(OfflineScan::NextHeight))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(OfflinePayment::Table)
                    .if_not_exists()
                    .col(pk_auto(OfflinePayment::Idx))
                    .col(string_uniq(OfflinePayment::Outpoint))
                    .col(big_unsigned(OfflinePayment::Height))
                    .col(big_unsigned(OfflinePayment::AmountSat))
                    .col(blob(OfflinePayment::SharedSecret))
                    .col(tiny_unsigned(OfflinePayment::Status))
                    .col(string_null(OfflinePayment::Details))
                    .col(string_null(OfflinePayment::AssetId))
                    .col(string_null(OfflinePayment::Amount))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            OfflinePayment::Table.into_iden(),
            OfflineScan::Table.into_iden(),
            OfflineProfile::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

#[derive(DeriveIden)]
enum OfflineProfile {
    Table,
    Idx,
    Profile,
}

#[derive(DeriveIden)]
enum OfflineScan {
    Table,
    Idx,
    NextHeight,
}

#[derive(DeriveIden)]
enum OfflinePayment {
    Table,
    Idx,
    Outpoint,
    Height,
    AmountSat,
    SharedSecret,
    Status,
    Details,
    AssetId,
    Amount,
}
