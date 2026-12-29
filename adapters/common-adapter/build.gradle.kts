plugins {
    `java-library`
    `maven-publish`
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(8)
    options.encoding = "UTF-8"
}

dependencies {
    api(project(":core"))
}

tasks.jar {
    archiveBaseName.set("centralcorp-auth-guard-common-adapter")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "common-adapter"
            from(components["java"])
        }
    }
}
