pluginManagement {
    repositories {
        maven {
            name = "NeoForged"
            url = uri("https://maven.neoforged.net/releases")
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "centralcorp-auth-guard-neoforge-1.20.6"
includeBuild("../..")
