package com.starkbypass.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StarkVpnLoopProtectionTest {
    private val ownPkg = "com.starkbypass.app"

    @Test
    fun disallowSelectedAlwaysExcludesOwnPackageFirst() {
        val plan = StarkVpnService.buildAppFilterPlan(
            splitMode = "disallow_selected",
            packages = listOf("com.example.bank", ownPkg, "  com.starkbypass.app  "),
            ownPackage = ownPkg,
            userClearedAllow = false
        )
        assertTrue(plan is StarkVpnService.AppFilterPlan.Disallow)
        val disallowed = (plan as StarkVpnService.AppFilterPlan.Disallow).disallowedPackages
        assertEquals(listOf(ownPkg, "com.example.bank"), disallowed)
    }

    @Test
    fun disallowSelectedWithEmptyListStillExcludesOwnPackage() {
        val plan = StarkVpnService.buildAppFilterPlan(
            splitMode = "disallow_selected",
            packages = emptyList(),
            ownPackage = ownPkg,
            userClearedAllow = false
        )
        assertEquals(StarkVpnService.AppFilterPlan.Disallow(listOf(ownPkg)), plan)
    }

    @Test
    fun allowSelectedNeverIncludesOwnPackageEvenIfRequested() {
        val plan = StarkVpnService.buildAppFilterPlan(
            splitMode = "allow_selected",
            packages = listOf("com.google.android.youtube", ownPkg, " com.starkbypass.app "),
            ownPackage = ownPkg,
            userClearedAllow = false
        )
        assertTrue(plan is StarkVpnService.AppFilterPlan.AllowOnly)
        val allowed = (plan as StarkVpnService.AppFilterPlan.AllowOnly).allowedPackages
        assertEquals(listOf("com.google.android.youtube"), allowed)
        assertFalse(allowed.contains(ownPkg))
    }

    @Test
    fun allowSelectedWithOnlyOwnPackageOrUserClearedFallsBackToDisallowSelf() {
        val cleared = StarkVpnService.buildAppFilterPlan(
            splitMode = "allow_selected",
            packages = emptyList(),
            ownPackage = ownPkg,
            userClearedAllow = true
        )
        assertEquals(StarkVpnService.AppFilterPlan.Disallow(listOf(ownPkg)), cleared)

        val onlySelf = StarkVpnService.buildAppFilterPlan(
            splitMode = "allow_selected",
            packages = listOf(ownPkg),
            ownPackage = ownPkg,
            userClearedAllow = false
        )
        assertEquals(StarkVpnService.AppFilterPlan.Disallow(listOf(ownPkg)), onlySelf)
    }

    @Test
    fun allowSelectedDefaultListExcludesOwnPackage() {
        val plan = StarkVpnService.buildAppFilterPlan(
            splitMode = "allow_selected",
            packages = emptyList(),
            ownPackage = ownPkg,
            userClearedAllow = false
        )
        assertTrue(plan is StarkVpnService.AppFilterPlan.AllowOnly)
        val allowed = (plan as StarkVpnService.AppFilterPlan.AllowOnly).allowedPackages
        assertTrue(allowed.isNotEmpty())
        assertFalse(allowed.contains(ownPkg))
    }
}
