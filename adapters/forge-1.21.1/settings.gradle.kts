pluginManagement {
    repositories {
        maven {
            name = "MinecraftForge"
            url = uri("https://maven.minecraftforge.net/")
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "centralcorp-auth-guard-forge-1.21.1"
includeBuild("../..")
