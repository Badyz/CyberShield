package com.badruddin.fypcybershield.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity
import kotlinx.coroutines.flow.Flow

/**
 * Room DAO for the [user_whitelist] table.
 *
 * The [identifier_string] column has a UNIQUE constraint, so:
 *   • [addToWhitelist] with [OnConflictStrategy.IGNORE] silently skips duplicates.
 *   • [isWhitelisted] is a fast point-lookup, not a full table scan.
 */
@Dao
interface UserWhitelistDao {

    // ── Insert ────────────────────────────────────────────────────────────────

    /**
     * Add a new entry to the whitelist.
     * If [identifierString] already exists the insert is silently ignored
     * (no crash, no duplicate row).
     * Returns the new row [id], or -1 if the row was ignored.
     */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun addToWhitelist(entry: UserWhitelistEntity): Long

    /**
     * Bulk-insert multiple whitelist entries — useful for importing a saved list.
     * Duplicates are ignored.
     */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun addAll(entries: List<UserWhitelistEntity>)

    // ── Select — observe (Flow) ───────────────────────────────────────────────

    /**
     * Stream of every whitelisted entry, alphabetically sorted.
     * The UI collects this to build the whitelist management screen.
     */
    @Query("SELECT * FROM user_whitelist ORDER BY identifier_string ASC")
    fun getAllWhitelistEntries(): Flow<List<UserWhitelistEntity>>

    /**
     * Stream of entries filtered by [type] ("APP" or "URL").
     * Useful for showing separate tabs for apps vs. URLs.
     */
    @Query(
        """
        SELECT * FROM user_whitelist
        WHERE type = :type
        ORDER BY identifier_string ASC
        """
    )
    fun getWhitelistEntriesByType(type: String): Flow<List<UserWhitelistEntity>>

    /**
     * Total count of whitelisted items, as a live observable.
     * Shown in the dashboard stats row.
     */
    @Query("SELECT COUNT(*) FROM user_whitelist")
    fun getWhitelistCount(): Flow<Int>

    // ── Select — one-shot (suspend) ───────────────────────────────────────────

    /**
     * Check whether a specific package name or URL is on the whitelist.
     * Call before running a scan — if [true], skip analysis for this target.
     *
     * Uses a direct indexed lookup on [identifier_string] → O(log n).
     */
    @Query(
        """
        SELECT COUNT(*) > 0
        FROM user_whitelist
        WHERE identifier_string = :identifierString
        """
    )
    suspend fun isWhitelisted(identifierString: String): Boolean

    /**
     * Fetch a single whitelist entry by its exact [identifierString], or null
     * if it has not been whitelisted.
     */
    @Query(
        """
        SELECT * FROM user_whitelist
        WHERE identifier_string = :identifierString
        LIMIT 1
        """
    )
    suspend fun getEntryByIdentifier(identifierString: String): UserWhitelistEntity?

    // ── Delete ────────────────────────────────────────────────────────────────

    /** Remove a whitelist entry by its row [id]. */
    @Query("DELETE FROM user_whitelist WHERE id = :id")
    suspend fun removeById(id: Long)

    /**
     * Remove a whitelist entry by its [identifierString].
     * Preferred over [removeById] when you have the string but not the id.
     */
    @Query("DELETE FROM user_whitelist WHERE identifier_string = :identifierString")
    suspend fun removeByIdentifier(identifierString: String)

    /** Remove all entries of a given [type] ("APP" or "URL"). */
    @Query("DELETE FROM user_whitelist WHERE type = :type")
    suspend fun removeAllByType(type: String)

    /** Wipe the entire whitelist — used during "reset app data". */
    @Query("DELETE FROM user_whitelist")
    suspend fun clearWhitelist()
}
