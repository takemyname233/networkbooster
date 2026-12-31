package com.siteaccelerator.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.siteaccelerator.app.ui.AppRoot
import com.siteaccelerator.app.ui.SiteAcceleratorTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val runtime = (application as AcceleratorApplication).runtime
        setContent {
            SiteAcceleratorTheme {
                AppRoot(runtime)
            }
        }
    }
}
