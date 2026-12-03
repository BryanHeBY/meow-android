package io.github.bryanheby.meowz.android

import android.app.Application
import android.content.Context
import io.github.bryanheby.meowz.android.database.ClashProfile
import io.github.bryanheby.meowz.android.database.PrivateDatabase

object Core {
    lateinit var app: Application
    val deviceStorage: Context get() = app

    fun init(app: Application) {
        this.app = app
    }

    val currentProfile: ClashProfile?
        get() = PrivateDatabase.profileDao.getSelected()
}
