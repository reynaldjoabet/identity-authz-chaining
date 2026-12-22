import sbt._

object Dependencies {
  private object Version {
    val munit            = "1.3.7"
    val munitCatsEffect  = "2.2.1"
    val catsEffect       = "3.7.1"
    val http4s           = "0.23.39"
    val jsoniter         = "2.45.0"
    val nimbusJoseJwt    = "10.11"
    val iron             = "3.4.1"
    val log4cats         = "2.8.0"
    val ciris            = "3.15.2"
    val logback          = "1.5.32"
    val zio              = "2.1.28"
    val zioHttp          = "3.12.1"
    val zioLogging       = "2.5.5"
    val doobie           = "1.0.0-RC13" // the one iron-doobie is built for
    val skunk            = "2.0.0-RC3"
    val magnum           = "2.0.0"
    val quill            = "4.9.0"
    val postgresql       = "42.7.15"
    val embeddedPostgres = "2.2.3"
    val postgresBinaries = "19.0.0"
  }

  lazy val munit           = "org.scalameta" %% "munit" % Version.munit
  lazy val munitCatsEffect =
    "org.typelevel" %% "munit-cats-effect" % Version.munitCatsEffect

  lazy val catsEffect   = "org.typelevel" %% "cats-effect"   % Version.catsEffect
  lazy val http4sDsl    = "org.http4s"    %% "http4s-dsl"    % Version.http4s
  lazy val http4sClient = "org.http4s"    %% "http4s-client" % Version.http4s

  // The HTTP client the library builds by default, to fetch other parties' keys and metadata and to call token
  // endpoints. Callers can pass any http4s Client instead.
  lazy val http4sEmberClient = "org.http4s" %% "http4s-ember-client" % Version.http4s

  // The HTTP server the authorization server apps run on.
  lazy val http4sEmberServer = "org.http4s" %% "http4s-ember-server" % Version.http4s

  // Configuration from environment variables and files, checked when the app starts.
  lazy val ciris = "is.cir" %% "ciris" % Version.ciris

  // JSON. The macros write the codecs while compiling, so they are not needed at run time.
  private def jsoniter(a: String) =
    "com.github.plokhotnyuk.jsoniter-scala" %% s"jsoniter-scala-$a" % Version.jsoniter

  lazy val jsoniterCore   = jsoniter("core")
  lazy val jsoniterMacros = jsoniter("macros")

  // Refined types for the domain model.
  lazy val iron = "io.github.iltotore" %% "iron" % Version.iron

  // jsoniter codecs for refined types, which check what they read. Needs `import io.github.iltotore.iron.jsoniter.given`.
  lazy val ironJsoniter = "io.github.iltotore" %% "iron-jsoniter" % Version.iron

  // Logging: the modules use the API only; the apps add the SLF4J bridge and Logback.
  lazy val log4catsCore    = "org.typelevel" %% "log4cats-core"   % Version.log4cats
  lazy val log4catsSlf4j   = "org.typelevel" %% "log4cats-slf4j"  % Version.log4cats
  lazy val logback         = "ch.qos.logback" % "logback-classic" % Version.logback
  lazy val log4catsTesting =
    "org.typelevel" %% "log4cats-testing" % Version.log4cats

  // ZIO and zio-http, for the modules under modules/zio. ZIO reads configuration and logs by itself; the app sends its
  // log lines to SLF4J, and so to Logback like the cats app's.
  lazy val zioCore         = "dev.zio" %% "zio"               % Version.zio
  lazy val zioTest         = "dev.zio" %% "zio-test"          % Version.zio
  lazy val zioTestSbt      = "dev.zio" %% "zio-test-sbt"      % Version.zio
  lazy val zioHttp         = "dev.zio" %% "zio-http"          % Version.zioHttp
  lazy val zioLoggingSlf4j = "dev.zio" %% "zio-logging-slf4j" % Version.zioLogging

  // SQL on cats-effect. doobie works with any JDBC database, skunk with Postgres only and without JDBC. The
  // versions are release candidates: doobie has no 1.0.0 yet, and iron-skunk is built against skunk 2.
  lazy val doobieCore     = "org.typelevel" %% "doobie-core"     % Version.doobie
  lazy val doobiePostgres = "org.typelevel" %% "doobie-postgres" % Version.doobie
  lazy val skunk          = "org.tpolecat"  %% "skunk-core"      % Version.skunk

  // doobie and skunk codecs for refined types, which check what they read. Magnum and Quill have none.
  lazy val ironDoobie = "io.github.iltotore" %% "iron-doobie" % Version.iron
  lazy val ironSkunk  = "io.github.iltotore" %% "iron-skunk"  % Version.iron

  // SQL on ZIO. Magnum takes SQL as text; Quill (ProtoQuill, its Scala 3 version) writes it from Scala queries. Neither
  // can stop a running query when its fiber is interrupted: set Postgres' statement_timeout.
  lazy val magnumZio    = "com.augustnagro" %% "magnumzio"      % Version.magnum
  lazy val magnumPg     = "com.augustnagro" %% "magnumpg"       % Version.magnum // arrays
  lazy val quillJdbcZio = "dev.zio"         %% "quill-jdbc-zio" % Version.quill

  // The Postgres JDBC driver, for Magnum and Quill. doobie-postgres brings its own; skunk needs none.
  lazy val postgresql = "org.postgresql" % "postgresql" % Version.postgresql

  // A real PostgreSQL for tests, without Docker. The library brings the programs for Linux, Windows and Intel Macs.
  lazy val embeddedPostgres       = "io.zonky.test" % "embedded-postgres" % Version.embeddedPostgres
  lazy val embeddedPostgresMacArm =
    "io.zonky.test.postgres" % "embedded-postgres-binaries-darwin-arm64v8" % Version.postgresBinaries

  // JOSE / JWT: parsing, signing and verifying. The WAG rules live in this project.
  lazy val nimbusJoseJwt =
    "com.nimbusds" % "nimbus-jose-jwt" % Version.nimbusJoseJwt
}
