package com.starkbypass.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StarkVpnPluginSecurityTest {

    @Test
    fun externalUrlAllowsOnlyHttpsHttpAndTgSchemes() {
        assertTrue(StarkVpnPlugin.isAllowedExternalUrl("https://github.com/hufrea/byedpi"))
        assertTrue(StarkVpnPlugin.isAllowedExternalUrl("http://example.com"))
        assertTrue(StarkVpnPlugin.isAllowedExternalUrl("tg://proxy?server=127.0.0.1&port=1443&secret=dd00"))

        assertFalse(StarkVpnPlugin.isAllowedExternalUrl(""))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("file:///data/data/com.starkbypass.app/files/starkbypass.db"))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("content://com.starkbypass.app.fileprovider/diagnostics/a.txt"))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("intent://scan/#Intent;scheme=zxing;end"))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("javascript:alert(1)"))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("tel:+1234567890"))
        assertFalse(StarkVpnPlugin.isAllowedExternalUrl("https://example.com/\nEvil"))
    }

    @Test
    fun diagnosticsFileNameSanitizerBlocksTraversalAndDotNames() {
        assertEquals("starkbypass-diagnostics.txt", StarkVpnPlugin.sanitizeDiagnosticsFileName(".."))
        assertEquals("starkbypass-diagnostics.txt", StarkVpnPlugin.sanitizeDiagnosticsFileName("."))
        assertEquals("starkbypass-diagnostics.txt", StarkVpnPlugin.sanitizeDiagnosticsFileName("..."))
        assertEquals("starkbypass-diagnostics.txt", StarkVpnPlugin.sanitizeDiagnosticsFileName("   "))
        assertEquals(
            "etc_passwd",
            StarkVpnPlugin.sanitizeDiagnosticsFileName("../../etc/passwd")
        )
        assertEquals(
            "starkbypass-diagnostics.txt",
            StarkVpnPlugin.sanitizeDiagnosticsFileName("starkbypass-diagnostics.txt")
        )
    }
}
