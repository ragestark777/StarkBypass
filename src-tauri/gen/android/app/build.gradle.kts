import java.io.File
import java.util.Properties
import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

abstract class BuildCiadpiTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceDir: DirectoryProperty

    @get:Input
    abstract val ndkDirPath: Property<String>

    @get:Input
    abstract val apiLevel: Property<Int>

    @get:Input
    abstract val targetTriple: Property<String>

    @get:OutputFile
    abstract val outputBinary: RegularFileProperty

    @TaskAction
    fun build() {
        val srcDir = sourceDir.get().asFile
        val mainC = File(srcDir, "main.c")
        if (!mainC.isFile) {
            throw GradleException(
                "byedpi sources not found at ${srcDir.absolutePath}. Run: git submodule update --init --recursive"
            )
        }

        val ndkDir = File(ndkDirPath.get())
        val prebuiltDir = File(ndkDir, "toolchains/llvm/prebuilt")
        val hostDirs = prebuiltDir.listFiles { f -> f.isDirectory }?.sortedBy { it.name }.orEmpty()
        val isWindows = System.getProperty("os.name").startsWith("Windows", ignoreCase = true)
        val clangName = if (isWindows) "clang.exe" else "clang"
        val clangExe = hostDirs
            .map { File(it, "bin/$clangName") }
            .firstOrNull { it.isFile }
            ?: throw GradleException(
                "Android NDK clang not found under ${prebuiltDir.absolutePath}. Check ANDROID_NDK_HOME."
            )

        // Exact upstream source list from hufrea/byedpi Makefile (excluding win_service.c)
        val sources = listOf(
            "packets.c",
            "main.c",
            "conev.c",
            "proxy.c",
            "desync.c",
            "mpool.c",
            "extend.c",
        ).map { File(srcDir, it).absolutePath }

        val outFile = outputBinary.get().asFile
        outFile.parentFile.mkdirs()

        // PIE executable disguised as libciadpi.so for Android 10+ nativeLibraryDir execution.
        // 16KB page-size alignment flag taken from ByeByeDPI (app/src/main/cpp/CMakeLists.txt) for Android 15+.
        val args = listOf(
            "--target=${targetTriple.get()}${apiLevel.get()}",
            "-D_DEFAULT_SOURCE",
            "-I${srcDir.absolutePath}",
            "-std=c99",
            "-O2",
            "-Wall",
            "-Wno-unused",
            "-Wextra",
            "-Wno-unused-parameter",
            "-pedantic",
            "-fPIE",
            "-pie",
            "-Wl,-z,max-page-size=16384",
            "-Wl,--build-id=sha1",
            "-o",
            outFile.absolutePath,
        ) + sources

        execOperations.exec {
            executable(clangExe.absolutePath)
            args(args)
        }.assertNormalExitValue()
    }
}

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

android {
    compileSdk = 37
    namespace = "com.starkbypass.app"
    defaultConfig {
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        applicationId = "com.starkbypass.app"
        minSdk = 24
        targetSdk = 37
        versionCode = tauriProperties.getProperty("tauri.android.versionCode", "1003").toInt()
        versionName = tauriProperties.getProperty("tauri.android.versionName", "0.1.3")
    }
    signingConfigs {
        create("release") {
            val keystoreProps = Properties().apply {
                val propsFile = file("keystore.properties")
                if (propsFile.exists()) {
                    propsFile.inputStream().use { load(it) }
                }
            }
            storeFile = file(keystoreProps.getProperty("storeFile", "starkbypass-release.jks"))
            storePassword = keystoreProps.getProperty("storePassword", "")
            keyAlias = keystoreProps.getProperty("keyAlias", "starkbypass")
            keyPassword = keystoreProps.getProperty("keyPassword", "")
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
            packaging {
                jniLibs.keepDebugSymbols.add("*/arm64-v8a/*.so")
                jniLibs.keepDebugSymbols.add("*/armeabi-v7a/*.so")
                jniLibs.keepDebugSymbols.add("*/x86/*.so")
                jniLibs.keepDebugSymbols.add("*/x86_64/*.so")
            }
        }
        getByName("release") {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                *fileTree(".") {
                  include("**/*.pro")
                  exclude("build/**")
                }.files.toTypedArray()
            )
        }
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    buildFeatures {
        buildConfig = true
    }
}

val ciadpiSourceDir = layout.projectDirectory.dir("../../../../third_party/byedpi")
val ciadpiNdkDirProvider = providers.environmentVariable("ANDROID_NDK_HOME")
    .orElse(providers.environmentVariable("NDK_HOME"))
    .orElse(provider { android.ndkDirectory.absolutePath })

val ciadpiAbiTargets = mapOf(
    "Arm64" to ("arm64-v8a" to "aarch64-linux-android"),
    "Arm" to ("armeabi-v7a" to "armv7a-linux-androideabi"),
)

val ciadpiBuildTasks = ciadpiAbiTargets.mapValues { (archCap, abiAndTriple) ->
    val (abi, triple) = abiAndTriple
    tasks.register<BuildCiadpiTask>("buildCiadpi$archCap") {
        group = "build"
        description = "Compile hufrea/byedpi (ciadpi) PIE binary for $abi into jniLibs"
        sourceDir.set(ciadpiSourceDir)
        ndkDirPath.set(ciadpiNdkDirProvider)
        apiLevel.set(24)
        targetTriple.set(triple)
        outputBinary.set(layout.projectDirectory.file("src/main/jniLibs/$abi/libciadpi.so"))
    }
}

val buildCiadpi = tasks.register("buildCiadpi") {
    group = "build"
    description = "Compile hufrea/byedpi (ciadpi) PIE binaries for arm64-v8a and armeabi-v7a"
    dependsOn(ciadpiBuildTasks.values)
}

afterEvaluate {
    for (profile in listOf("Debug", "Release")) {
        tasks.findByName("mergeUniversal${profile}JniLibFolders")?.dependsOn(buildCiadpi)
        ciadpiBuildTasks.forEach { (archCap, taskProvider) ->
            tasks.findByName("merge${archCap}${profile}JniLibFolders")?.dependsOn(taskProvider)
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_1_8
    }
}

rust {
    rootDirRel = "../../../"
}

dependencies {
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.4")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.0")
}

apply(from = file("tauri.build.gradle.kts"))
