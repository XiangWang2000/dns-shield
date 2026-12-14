// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
  alias(libs.plugins.android.application) apply false
  alias(libs.plugins.kotlin.compose) apply false
  alias(libs.plugins.google.devtools.ksp) apply false
}

// Run the same host checks as verify.ps1 without re-entering Gradle.
tasks.register<Exec>("verifyTools") {
  group = "verification"
  description = "Check repository scripts, Python tools and packaged DNS assets."
  val shell = if (System.getProperty("os.name").startsWith("Windows")) "powershell.exe" else "pwsh"
  commandLine(shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "verify.ps1", "-Scope", "Tools")
}
