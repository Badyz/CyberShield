package com.badruddin.fypcybershield.data.local.database

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.room.TypeConverters
import androidx.sqlite.db.SupportSQLiteDatabase
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.ThreatDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.data.local.entity.ThreatEntity
import com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity

/**
 * Central Room database for CyberShield.
 *
 * ┌─────────────────────────────────────────────────────────────────────────┐
 * │  Table            │ Entity                │ DAO                         │
 * │───────────────────│───────────────────────│─────────────────────────────│
 * │  threats          │ ThreatEntity          │ ThreatDao                   │
 * │  scan_log         │ ScanLogEntity         │ ScanLogDao                  │
 * │  user_whitelist   │ UserWhitelistEntity   │ UserWhitelistDao             │
 * └─────────────────────────────────────────────────────────────────────────┘
 *
 * Schema version history
 * ─────────────────────────────────────────────────────────────────────────
 * v1  Initial schema — threats table only.
 * v2  Added scan_log and user_whitelist tables (see [MIGRATION_1_2]).
 * ─────────────────────────────────────────────────────────────────────────
 *
 * ⚠ Whenever you change an @Entity, increment [version] by 1 and add a
 *   corresponding Migration object to [AppModule.provideDatabase]'s
 *   .addMigrations(...) call.  Never use fallbackToDestructiveMigration()
 *   in production as it will erase all user data.
 */
@Database(
    entities = [
        ThreatEntity::class,
        ScanLogEntity::class,
        UserWhitelistEntity::class
    ],
    version      = 2,
    exportSchema = false        // set to true in production to keep schema history
)
@TypeConverters(Converters::class)
abstract class CyberShieldDatabase : RoomDatabase() {

    // ── DAO accessors (one per table) ─────────────────────────────────────────

    /** Access the [threats] table. */
    abstract fun threatDao(): ThreatDao

    /** Access the [scan_log] table. */
    abstract fun scanLogDao(): ScanLogDao

    /** Access the [user_whitelist] table. */
    abstract fun userWhitelistDao(): UserWhitelistDao

    // ── Constants ─────────────────────────────────────────────────────────────

    companion object {
        const val DATABASE_NAME = "cybershield.db"

        // ── Migrations ────────────────────────────────────────────────────────

        /**
         * v1 → v2: create the [scan_log] and [user_whitelist] tables.
         *
         * The SQL must match the Room-generated schema **exactly** — column
         * names, types, NOT NULL constraints, and index names all matter.
         * When in doubt, run `./gradlew generateRoomSchemas` and inspect the
         * generated JSON to verify the DDL.
         */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {

                // ── scan_log ──────────────────────────────────────────────
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `scan_log` (
                        `id`            INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `timestamp`     INTEGER NOT NULL,
                        `package_name`  TEXT    NOT NULL,
                        `threat_result` TEXT    NOT NULL
                    )
                    """.trimIndent()
                )
                // Index on package_name for fast per-app history lookups
                db.execSQL(
                    """
                    CREATE INDEX IF NOT EXISTS `index_scan_log_package_name`
                    ON `scan_log` (`package_name`)
                    """.trimIndent()
                )

                // ── user_whitelist ────────────────────────────────────────
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `user_whitelist` (
                        `id`                INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `identifier_string` TEXT    NOT NULL,
                        `type`              TEXT    NOT NULL
                    )
                    """.trimIndent()
                )
                // Unique index on identifier_string — prevents duplicate whitelist entries
                db.execSQL(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS `index_user_whitelist_identifier_string`
                    ON `user_whitelist` (`identifier_string`)
                    """.trimIndent()
                )
            }
        }
    }
}
