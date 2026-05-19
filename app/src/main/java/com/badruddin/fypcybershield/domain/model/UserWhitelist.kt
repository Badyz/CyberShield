package com.badruddin.fypcybershield.domain.model

/**
 * Domain model representing one entry in the user-managed whitelist.
 * Whitelisted identifiers are skipped during scanning.
 *
 * @param id               Auto-generated primary key.
 * @param identifierString The app package name or URL being whitelisted.
 *                         Must be unique across the table.
 * @param type             Whether this entry represents an app or a URL.
 */
data class UserWhitelist(
    val id: Long = 0,
    val identifierString: String,
    val type: WhitelistType
)

/**
 * Distinguishes the two kinds of identifiers a user can whitelist.
 * Stored as its [name] string in the `user_whitelist.type` column.
 */
enum class WhitelistType {
    /** Android package name — e.g. "com.whatsapp" */
    APP,

    /** Full URL or domain — e.g. "https://trusted-site.com" */
    URL
}
