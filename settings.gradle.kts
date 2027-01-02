pluginManagement {
  val ksp = "com.google.devtools.ksp"
  // The KSP marker POM only points to this same-version implementation on Maven Central.
  resolutionStrategy {
    eachPlugin {
      if (requested.id.id == ksp && requested.version != null) {
        useModule("$ksp:symbol-processing-gradle-plugin:${requested.version}")
      }
    }
  }

  repositories {
    google {
      content {
        includeGroupByRegex("com\\.android.*")
        includeGroupByRegex("com\\.google.*")
        includeGroupByRegex("androidx.*")
        excludeGroup(ksp)
      }
    }
    mavenCentral()
    gradlePluginPortal()
  }
}

// plugins { id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0" }

dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    google {
      content { excludeGroup("com.google.devtools.ksp") }
    }
    mavenCentral()
  }
}

rootProject.name = "dns-shield"

include(":app")
