package com.starkbypass.app

object StarkNativeBridge {
    init {
        System.loadLibrary("stark_bypass_lib")
    }

    external fun nativeSetNativeLibDir(nativeLibDir: String)
    external fun nativeStartTun(service: StarkVpnService, tunFd: Int, filesDir: String): Boolean
    external fun nativeStopTun()
    external fun nativeStartTgProxy(filesDir: String): Boolean
    external fun nativeStopTgProxy()
    external fun nativeOnNetworkChanged(networkKey: String, displayName: String, networkType: String)
}
