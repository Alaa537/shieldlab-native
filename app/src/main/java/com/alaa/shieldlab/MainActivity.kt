package com.alaa.shieldlab

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val app = application as? ShieldApplication
        if (app != null) {
            val failure = try { app.runAllChecks() } catch (t: Throwable) {
                "onCreate_exception: ${t.message}"
            }
            if (failure != null) {
                app.handleFailure(failure)
                return
            }
        }

        findViewById<TextView>(R.id.statusText).text = "✓ All checks passed"
        // الفحص الدوري أصبح في ShieldApplication (background thread)
    }
}
