package com.badruddin.fypcybershield.di

import com.badruddin.fypcybershield.data.repository.ThreatRepositoryImpl
import com.badruddin.fypcybershield.domain.repository.ThreatRepository
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

/**
 * Hilt module that binds the domain interface → concrete implementation.
 * Using @Binds (instead of @Provides) avoids creating an extra object.
 */
@Module
@InstallIn(SingletonComponent::class)
abstract class RepositoryModule {

    @Binds
    @Singleton
    abstract fun bindThreatRepository(
        impl: ThreatRepositoryImpl
    ): ThreatRepository
}
