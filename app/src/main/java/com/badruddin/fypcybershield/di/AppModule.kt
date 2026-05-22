package com.badruddin.fypcybershield.di

import android.content.Context
import androidx.room.Room
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.ThreatDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.database.CyberShieldDatabase
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

/**
 * Hilt module — application-scoped singletons:
 *   • OkHttpClient            (with logging interceptor for debug builds)
 *   • Retrofit                (pointing at the local Python backend)
 *   • CyberShieldApiService
 *   • CyberShieldDatabase     (Room, with schema migrations registered)
 *   • ThreatDao
 *   • ScanLogDao
 *   • UserWhitelistDao
 */
@Module
@InstallIn(SingletonComponent::class)
object AppModule {

    // ── Network ───────────────────────────────────────────────────────────────

    /**
     * Base URL for the local Python backend.
     * 10.0.2.2 is the Android Emulator's alias for the host machine's localhost.
     * The trailing slash is required by Retrofit.
     */
    private const val BASE_URL = "http://10.0.2.2:8000/"

    @Provides
    @Singleton
    fun provideOkHttpClient(): OkHttpClient {
        val logging = HttpLoggingInterceptor().apply {
            level = HttpLoggingInterceptor.Level.BODY   // change to NONE in release builds
        }
        return OkHttpClient.Builder()
            .addInterceptor(logging)
            .connectTimeout(90, TimeUnit.SECONDS)   // /scan/hash can queue up to 60 s server-side
            .readTimeout(90, TimeUnit.SECONDS)
            .writeTimeout(90, TimeUnit.SECONDS)
            .build()
    }

    @Provides
    @Singleton
    fun provideRetrofit(okHttpClient: OkHttpClient): Retrofit =
        Retrofit.Builder()
            .baseUrl(BASE_URL)
            .client(okHttpClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()

    @Provides
    @Singleton
    fun provideCyberShieldApiService(retrofit: Retrofit): CyberShieldApiService =
        retrofit.create(CyberShieldApiService::class.java)

    // ── Local Database ─────────────────────────────────────────────────────────

    /**
     * Provides the single Room database instance.
     *
     * [addMigrations] registers every schema migration so Room can upgrade
     * an existing on-device database without losing user data.
     * Add future migrations here as the schema evolves:
     *
     *     .addMigrations(MIGRATION_1_2, MIGRATION_2_3, ...)
     */
    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): CyberShieldDatabase =
        Room.databaseBuilder(
            context,
            CyberShieldDatabase::class.java,
            CyberShieldDatabase.DATABASE_NAME
        )
        .addMigrations(CyberShieldDatabase.MIGRATION_1_2)
        // ── Development safety net ────────────────────────────────────────────
        // If the on-device database schema doesn't match the current entity
        // definitions (e.g. after reverting ThreatEntity from 8 → 5 columns),
        // Room will automatically wipe and recreate the database instead of
        // crashing with IllegalStateException.
        //
        // IMPORTANT: Remove this line before releasing to production — it
        // silently deletes all user data when a schema mismatch is detected.
        // Replace with a proper Migration object instead.
        .fallbackToDestructiveMigration()
        .build()

    // ── DAO providers (one per table) ─────────────────────────────────────────

    @Provides
    @Singleton
    fun provideThreatDao(database: CyberShieldDatabase): ThreatDao =
        database.threatDao()

    /**
     * Provides the [ScanLogDao] singleton.
     * Inject [ScanLogDao] wherever you need to read or write scan history.
     */
    @Provides
    @Singleton
    fun provideScanLogDao(database: CyberShieldDatabase): ScanLogDao =
        database.scanLogDao()

    /**
     * Provides the [UserWhitelistDao] singleton.
     * Inject [UserWhitelistDao] wherever you need to check or modify the whitelist.
     */
    @Provides
    @Singleton
    fun provideUserWhitelistDao(database: CyberShieldDatabase): UserWhitelistDao =
        database.userWhitelistDao()
}
