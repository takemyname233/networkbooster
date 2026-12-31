package com.siteaccelerator.app

import android.app.Application
import com.siteaccelerator.app.core.AppRuntime

class AcceleratorApplication : Application() {
    lateinit var runtime: AppRuntime
        private set

    override fun onCreate() {
        super.onCreate()
        runtime = AppRuntime(this)
    }
}
