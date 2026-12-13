package com.example.nfcx

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import com.example.MainActivity
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NfcXComposeUiRobolectricTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun `scanner loads first and user can navigate to explorer, memory, security, and dashboard`() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("scanner_screen").assertIsDisplayed()

        // Open Tag Explorer via bottom nav
        composeRule.onNodeWithTag("bottom_nav_tag_explorer").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("tag_explorer_screen").assertIsDisplayed()

        // Open Memory Studio via bottom nav
        composeRule.onNodeWithTag("bottom_nav_memory_studio").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("memory_open_scanner_btn").assertIsDisplayed()

        // Open Security Analyzer via bottom nav
        composeRule.onNodeWithTag("bottom_nav_security_analyzer").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("security_open_scanner_btn").assertIsDisplayed()

        // Open Dashboard via bottom nav
        composeRule.onNodeWithTag("bottom_nav_dashboard").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("dashboard_screen").assertIsDisplayed()
    }
}
