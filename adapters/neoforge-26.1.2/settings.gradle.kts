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

rootProject.name = "centralcorp-auth-guard-neoforge-26.1.2"
includeBuild("../..")
