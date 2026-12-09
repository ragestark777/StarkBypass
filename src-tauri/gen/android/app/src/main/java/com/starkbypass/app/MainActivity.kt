package com.starkbypass.app

import android.os.Bundle
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    applicationInfo.nativeLibraryDir?.let { dir ->
      StarkNativeBridge.nativeSetNativeLibDir(dir)
    }
  }
}
