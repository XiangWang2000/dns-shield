package io.github.xiangwang2000.dnsshield.ui

import android.app.Instrumentation
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import java.io.File

internal val AccessibilityNodeInfo.checkedCompat: Boolean
    get() = if (Build.VERSION.SDK_INT >= 36) {
        checked == AccessibilityNodeInfo.CHECKED_STATE_TRUE
    } else {
        @Suppress("DEPRECATION")
        isChecked
    }

internal class UiTestDriver(
    private val instrumentation: Instrumentation,
    private val captureDirectory: String
) {
    fun capture(name: String) {
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), captureDirectory)
        check(directory.isDirectory || directory.mkdirs())
        val screenshot = requireNotNull(instrumentation.uiAutomation.takeScreenshot())
        try {
            File(directory, name).outputStream().use { assertTrue(screenshot.compress(Bitmap.CompressFormat.PNG, 100, it)) }
        } finally {
            screenshot.recycle()
        }
    }

    fun countText(text: String): Int {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return 0
        fun count(node: AccessibilityNodeInfo): Int =
            (if (node.text?.toString() == text) 1 else 0) +
                (0 until node.childCount).sumOf { index -> node.getChild(index)?.let { count(it) } ?: 0 }
        return count(root)
    }

    fun clickText(text: String) {
        fun find(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (node.text?.toString() == text || node.contentDescription?.toString() == text) {
                var target: AccessibilityNodeInfo? = node
                while (target != null && !target.isClickable) target = target.parent
                return target
            }
            for (index in 0 until node.childCount) {
                node.getChild(index)?.let { child -> find(child)?.let { return it } }
            }
            return null
        }
        waitUntil { instrumentation.uiAutomation.rootInActiveWindow?.let { find(it) } != null }
        val node = requireNotNull(instrumentation.uiAutomation.rootInActiveWindow?.let { find(it) })
        assertTrue(node.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    fun setText(tag: String, value: String) {
        val arguments = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
        }
        assertTrue("Cannot enter text in $tag", requireNode(tag).performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, arguments))
        waitUntil { textIn(requireNode(tag)).contains(value) }
    }

    fun click(tag: String) {
        assertTrue("Cannot click $tag", requireNode(tag).performAction(AccessibilityNodeInfo.ACTION_CLICK))
        SystemClock.sleep(150)
    }

    fun clickVisible(tag: String, scrollTag: String) {
        scrollVisible(tag, scrollTag) { node -> node.performAction(AccessibilityNodeInfo.ACTION_CLICK) }
        instrumentation.waitForIdleSync()
    }

    fun scrollTextVisible(text: String, scrollTag: String) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            if (textVisible(text)) return
            requireNode(scrollTag).performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
            SystemClock.sleep(100)
        }
        dumpFailure("cannot-reach-text")
        fail("Cannot reach text in " + scrollTag)
    }

    private fun textVisible(text: String): Boolean {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return false
        fun find(node: AccessibilityNodeInfo): Boolean =
            (node.text?.toString() == text && node.isVisibleToUser) ||
                (0 until node.childCount).any { index -> node.getChild(index)?.let(::find) == true }
        return find(root)
    }

    fun scrollVisible(
        tag: String,
        scrollTag: String,
        onVisible: (AccessibilityNodeInfo) -> Boolean = { true }
    ) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            val target = findNode(tag)
            if (target?.isVisibleToUser == true) {
                if (onVisible(target)) return
            } else {
                // Let Compose finish the page scroll before requesting the next one.
                if (requireNode(scrollTag).performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)) {
                    SystemClock.sleep(250)
                }
            }
            SystemClock.sleep(100)
        }
        dumpFailure("cannot-reach-" + tag)
        fail("Cannot reach $tag in $scrollTag. Visible tags: " + visibleTags())
    }

    fun scrollFormFieldIntoView(tag: String, scrollTag: String) {
        scrollInSmallSteps(
            tag, scrollTag, listOf(
                "dialog_dns_doh_input", "dialog_dns_bootstrap_input",
                "dialog_dns_secondary_doh_input", "dialog_dns_secondary_bootstrap_input"
            )
        )
    }

    fun scrollInSmallSteps(
        tag: String,
        scrollTag: String,
        followingTags: List<String>,
        ready: (AccessibilityNodeInfo) -> Boolean = { true }
    ) {
        val deadline = SystemClock.uptimeMillis() + 10_000
        val density = instrumentation.targetContext.resources.displayMetrics.density
        while (SystemClock.uptimeMillis() < deadline) {
            val target = findNode(tag)
            if (target?.isVisibleToUser == true && ready(target)) return
            val bounds = Rect().also { requireNode(scrollTag).getBoundsInScreen(it) }
            val step = minOf((100 * density).toInt(), bounds.height() / 4).coerceAtLeast(1)
            val x = bounds.exactCenterX()
            val startY = bounds.centerY().toFloat()
            // A later item is visible when the target has scrolled above the viewport.
            val passed = followingTags.any { findNode(it)?.isVisibleToUser == true }
            val endY = startY + if (passed) step else -step
            val downTime = SystemClock.uptimeMillis()
            fun send(action: Int, y: Float) {
                val event = MotionEvent.obtain(downTime, SystemClock.uptimeMillis(), action, x, y, 0)
                    .apply { source = InputDevice.SOURCE_TOUCHSCREEN }
                try { instrumentation.sendPointerSync(event) } finally { event.recycle() }
            }
            send(MotionEvent.ACTION_DOWN, startY)
            repeat(5) { index ->
                send(MotionEvent.ACTION_MOVE, startY + (endY - startY) * ((index + 1) / 5f))
                SystemClock.sleep(45)
            }
            // Give the velocity tracker a stationary move before releasing the drag.
            send(MotionEvent.ACTION_MOVE, endY)
            SystemClock.sleep(70)
            send(MotionEvent.ACTION_UP, endY)
            SystemClock.sleep(150)
        }
        dumpFailure("cannot-reach-" + tag)
        fail("Cannot reach $tag in $scrollTag. Visible tags: " + visibleTags())
    }

    fun findNode(tag: String): AccessibilityNodeInfo? {
        val automation = instrumentation.uiAutomation
        // Refreshing a child cannot discover nodes missing from a cached LazyColumn.
        if (Build.VERSION.SDK_INT >= 34) automation.clearCache()
        val root = automation.rootInActiveWindow ?: return null
        fun find(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (node.viewIdResourceName == tag) {
                return node.takeIf { it.refresh() }
            }
            for (index in 0 until node.childCount) {
                node.getChild(index)?.let { find(it)?.let { found -> return found } }
            }
            return null
        }
        return find(root)
    }

    fun requireNode(tag: String): AccessibilityNodeInfo {
        waitUntil { findNode(tag) != null }
        return findNode(tag) ?: throw AssertionError("Missing accessible UI node: $tag")
    }

    fun textIn(node: AccessibilityNodeInfo): String = buildString {
        // Refresh descendants too because the cached text can survive recomposition.
        if (!node.refresh()) return@buildString
        node.text?.let { append(it) }
        for (index in 0 until node.childCount) node.getChild(index)?.let { append(textIn(it)) }
    }

    fun waitUntil(condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            if (condition()) return
            SystemClock.sleep(100)
        }
        val succeeded = condition()
        if (!succeeded) dumpFailure("timed-out-" + SystemClock.uptimeMillis())
        assertTrue("UI condition timed out", succeeded)
    }

    private fun visibleTags(): List<String> = buildList {
        fun visit(node: AccessibilityNodeInfo) {
            if (node.isVisibleToUser) node.viewIdResourceName?.let { add(it) }
            for (index in 0 until node.childCount) node.getChild(index)?.let(::visit)
        }
        instrumentation.uiAutomation.rootInActiveWindow?.let(::visit)
    }

    private fun dumpFailure(name: String) {
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), captureDirectory)
        check(directory.isDirectory || directory.mkdirs())
        val tree = buildString {
            fun visit(node: AccessibilityNodeInfo, depth: Int) {
                append("  ".repeat(depth)).append(node.viewIdResourceName).append(" | ")
                    .append(node.className).append(" | visible=").append(node.isVisibleToUser)
                    .append(" | clickable=").append(node.isClickable).append(" | text=").append(node.text).append('\n')
                for (index in 0 until node.childCount) node.getChild(index)?.let { visit(it, depth + 1) }
            }
            instrumentation.uiAutomation.rootInActiveWindow?.let { visit(it, 0) }
        }
        File(directory, name + ".txt").writeText(tree)
        capture(name + ".png")
    }
}
