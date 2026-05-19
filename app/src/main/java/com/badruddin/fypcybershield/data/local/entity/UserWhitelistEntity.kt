package com.badruddin.fypcybershield.data.local.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.badruddin.fypcybershield.domain.model.UserWhitelist
import com.badruddin.fypcybershield.domain.model.WhitelistType

/**
 * Room entity — maps to the [user_whitelist] table.
 *
 * Schema
 * ──────────────────────────────────────────────────────────────────────────
 * | Column             | SQLite type | Description                         |
 * |--------------------|-------------|-------------------------------------|
 * | id                 | INTEGER PK  | Auto-incremented row identifier      |
 * | identifier_string  | TEXT UNIQUE | App package name or URL string       |
 * | type               | TEXT        | WhitelistType enum name (APP / URL)  |
 * ──────────────────────────────────────────────────────────────────────────
 *
 * [identifierString] carries a UNIQUE constraint so the same package / URL
 * can never be whitelisted twice. Any attempted duplicate insert with
 * [OnConflictStrategy.IGNORE] will be silently dropped.
 */
@Entity(
    tableName = "user_whitelist",
    indices   = [Index(value = ["identifier_string"], unique = true)]
)
data class UserWhitelistEntity(

    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0,

    /** The app package name (e.g. "com.whatsapp") or URL being whitelisted. */
    @ColumnInfo(name = "identifier_string")
    val identifierString: String,

    /** Stored as the [WhitelistType] enum's [name] string. */
    @ColumnInfo(name = "type")
    val type: String
)

// ── Bidirectional mappers ─────────────────────────────────────────────────────

/** Converts a database row → clean domain object. */
fun UserWhitelistEntity.toDomain(): UserWhitelist = UserWhitelist(
    id               = id,
    identifierString = identifierString,
    type             = runCatching { WhitelistType.valueOf(type) }
                           .getOrDefault(WhitelistType.APP)
)

/** Converts a domain object → database row ready for insertion. */
fun UserWhitelist.toEntity(): UserWhitelistEntity = UserWhitelistEntity(
    id               = id,
    identifierString = identifierString,
    type             = type.name
)
