package com.badruddin.fypcybershield.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.badruddin.fypcybershield.data.local.entity.ThreatEntity
import kotlinx.coroutines.flow.Flow

/**
 * Room Data Access Object for the threats table.
 * Returns Flow so the UI reacts automatically to database changes.
 */
@Dao
interface ThreatDao {

    @Query("SELECT * FROM threats ORDER BY timestamp DESC")
    fun getAllThreats(): Flow<List<ThreatEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(threats: List<ThreatEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(threat: ThreatEntity): Long

    @Query("DELETE FROM threats")
    suspend fun clearAll()
}
