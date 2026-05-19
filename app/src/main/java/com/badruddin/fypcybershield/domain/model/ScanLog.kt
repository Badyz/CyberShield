package com.badruddin.fypcybershield.domain.model

/**
 * Domain model representing a single completed scan event.
 * No Room annotations — this is a pure Kotlin data class.
 *
 * @param id            Auto-generated primary key.
 * @param timestamp     Unix epoch milliseconds when the scan was performed.
 * @param packageName   Package name (e.g. "com.example.app") or URL that was scanned.
 * @param threatResult  Result category returned by the analysis engine.
 */
data class ScanLog(
    val id: Long = 0,
    val timestamp: Long,
    val packageName: String,
    val threatResult: ScanResult
)

/**
 * Possible outcomes of a security scan.
 * Stored as its [name] string in the `scan_log.threat_result` column.
 *
 * | Value       | Meaning                                          |
 * |-------------|--------------------------------------------------|
 * | CLEAN       | No threats detected                              |
 * | SUSPICIOUS  | Anomalies found; manual review recommended       |
 * | MALICIOUS   | Confirmed threat; immediate action required      |
 * | ERROR       | Scan could not complete (network / backend issue)|
 */
enum class ScanResult {
    CLEAN,
    SUSPICIOUS,
    MALICIOUS,
    ERROR
}
