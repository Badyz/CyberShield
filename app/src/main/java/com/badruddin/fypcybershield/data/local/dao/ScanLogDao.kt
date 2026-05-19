package com.badruddin.fypcybershield.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import kotlinx.coroutines.flow.Flow

/**
 * Room DAO for the [scan_log] table.
 *
 * Naming conventions used in queries:
 *   • Functions returning [Flow] are non-suspend — Room handles the coroutine dispatcher.
 *   • Functions that mutate data are [suspend] so callers must be inside a coroutine.
 */
@Dao
interface ScanLogDao {

    // ── Insert ────────────────────────────────────────────────────────────────

    /**
     * Insert a new scan result.
     * Returns the new row's [id] on success, or -1 if the insert was ignored.
     */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScanLog(log: ScanLogEntity): Long

    /**
     * Bulk-insert a list of scan results — useful when syncing from the backend.
     */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(logs: List<ScanLogEntity>)

    // ── Select — observe (Flow) ───────────────────────────────────────────────

    /**
     * Stream of every scan log, newest first.
     * The UI can [collect] this to react in real-time as new scans complete.
     */
    @Query("SELECT * FROM scan_log ORDER BY timestamp DESC")
    fun getAllScanLogs(): Flow<List<ScanLogEntity>>

    /**
     * Stream of all scan results for a specific package name or URL.
     * Useful for the "scan history" detail screen of a single app.
     */
    @Query(
        """
        SELECT * FROM scan_log
        WHERE package_name = :packageName
        ORDER BY timestamp DESC
        """
    )
    fun getScanLogsByPackage(packageName: String): Flow<List<ScanLogEntity>>

    /**
     * Stream of all scans that produced a specific [threatResult]
     * (e.g. "MALICIOUS", "SUSPICIOUS").
     */
    @Query(
        """
        SELECT * FROM scan_log
        WHERE threat_result = :result
        ORDER BY timestamp DESC
        """
    )
    fun getScanLogsByResult(result: String): Flow<List<ScanLogEntity>>

    /**
     * Stream of scans performed after [sinceTimestamp] (epoch millis).
     * Handy for a "last 24 hours" activity summary.
     */
    @Query(
        """
        SELECT * FROM scan_log
        WHERE timestamp >= :sinceTimestamp
        ORDER BY timestamp DESC
        """
    )
    fun getScanLogsAfter(sinceTimestamp: Long): Flow<List<ScanLogEntity>>

    /**
     * Total count of all scan records, as a live observable.
     * Shown in the Stats Row on the dashboard.
     */
    @Query("SELECT COUNT(*) FROM scan_log")
    fun getScanCount(): Flow<Int>

    /**
     * Count of scans grouped by result — useful for generating a pie-chart summary.
     * Returns a list of [ResultCount] projections.
     */
    @Query(
        """
        SELECT threat_result AS result, COUNT(*) AS count
        FROM scan_log
        GROUP BY threat_result
        """
    )
    fun getScanCountByResult(): Flow<List<ResultCount>>

    // ── Select — one-shot (suspend) ───────────────────────────────────────────

    /**
     * Returns the single most recent scan for a given package name, or null if
     * this package has never been scanned.
     */
    @Query(
        """
        SELECT * FROM scan_log
        WHERE package_name = :packageName
        ORDER BY timestamp DESC
        LIMIT 1
        """
    )
    suspend fun getLatestScanForPackage(packageName: String): ScanLogEntity?

    // ── Delete ────────────────────────────────────────────────────────────────

    /** Delete a single log entry by its [id]. */
    @Query("DELETE FROM scan_log WHERE id = :id")
    suspend fun deleteScanLogById(id: Long)

    /** Delete all logs for a given package name or URL. */
    @Query("DELETE FROM scan_log WHERE package_name = :packageName")
    suspend fun deleteLogsForPackage(packageName: String)

    /** Wipe every row in the table — used during "reset app data". */
    @Query("DELETE FROM scan_log")
    suspend fun clearAllScanLogs()
}

// ── Projection data class ─────────────────────────────────────────────────────

/**
 * Lightweight projection returned by [ScanLogDao.getScanCountByResult].
 * Room maps each row of the GROUP BY query directly onto this class.
 */
data class ResultCount(
    val result: String,
    val count: Int
)
