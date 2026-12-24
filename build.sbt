import Dependencies._

ThisBuild / scalaVersion := "3.9.0"
ThisBuild / version      := "0.1.0-SNAPSHOT"

ThisBuild / scalacOptions := Seq(
  "-encoding",
  "UTF-8",
  "-no-indent",
  "-deprecation",
  "-feature",
  "-unchecked",
  "-Werror",
  "-Wunused:all",
  "-Wvalue-discard",
  "-Wnonunit-statement",
  "-language:strictEquality",
  "-Xcheck-macros",
  "-Xmax-inlines:64"
)

// Tell the compiler that source paths in SemanticDB files (used by Metals for find references,
// rename, etc.) are relative to this project folder.
// Without it, Scala 3 uses the folder the compiler runs in. With sbt that is the project folder too,
// so the output is the same, but Metals Doctor can't know that and shows a Semanticdb warning.
// sbt replaces "${BASE}/" with the build's root folder just before compiling (the "/" is required).
// An absolute path here would be part of the compile cache key, so another checkout of the same code
// could not reuse the cached results.
ThisBuild / semanticdbOptions ++= Seq("-sourceroot", "${BASE}/")

// Modules. The rules are written once, per role, and use no effect library. modules/cats and modules/zio run them, each
// with its own effect library, HTTP library and server, and neither depends on the other
// (docs/adr/0016-rules-shared-by-cats-and-zio.md). In all three the roles depend on each other in the same way:
//
//   authorization-server -> token-exchange, jwt-grant -> client-authentication -> core
//   authorization-server -> http                                                -> core
//   chaining-client                                                             -> core
//
// A module's tests may use the test kits of the modules it depends on ("test->test").

val withTests = "compile->compile;test->test"

// JSON codecs are derived while compiling, so the macros are not a run-time dependency. Only core (the protocol
// messages) and authorizationServer (the registrations file) derive codecs.
lazy val jsonMacros = jsoniterMacros % "compile-internal"

lazy val catsTests = Seq(munit % Test, munitCatsEffect % Test)
lazy val zioTests  = Seq(zioTest % Test, zioTestSbt % Test)

lazy val postgresTests = Seq(testcontainersPostgres % Test, postgresql % Test)

/** The tests start a PostgreSQL in Docker that is removed when their JVM ends, so they get one of their own: sbt's
  * keeps running.
  */
lazy val postgresTestJvm = Seq(Test / fork := true)

/** What both runnable servers have in common. `sbt <project>/Docker/publishLocal` builds the image (see
  * docker-compose.yml).
  */
lazy val serverApp = Seq(
  publish / skip     := true,
  run / fork         := true,
  dockerBaseImage    := "eclipse-temurin:21-jre-noble",
  dockerExposedPorts := Seq(8080),
  dockerUpdateLatest := true,
  // Containers get a share of the host's memory, not all of it.
  Universal / javaOptions ++= Seq("-J-XX:MaxRAMPercentage=75", "-J-XX:+ExitOnOutOfMemoryError")
)

// ---- The rules: no effect library, no I/O ----

/** The shared domain and the rules every role uses: value types, OAuth vocabulary, the token requests and responses,
  * metadata documents, JWT signing and checks, the key cache.
  */
lazy val core = project
  .in(file("modules/core"))
  .settings(
    name := "identity-authz-chaining-core",
    libraryDependencies ++= Seq(jsoniterCore, jsonMacros, iron, ironJsoniter, nimbusJoseJwt, munit % Test)
  )

/** Client authentication at a token endpoint (RFC 6749 section 2.3, RFC 7523, RFC 10070). */
lazy val clientAuthentication = project
  .in(file("modules/client-authentication"))
  .dependsOn(core % withTests)
  .settings(name := "identity-authz-chaining-client-authentication")

/** Domain A's side: the token exchange that issues the JWT authorization grant (RFC 10092 section 2.3). */
lazy val tokenExchange = project
  .in(file("modules/token-exchange"))
  .dependsOn(clientAuthentication % withTests)
  .settings(name := "identity-authz-chaining-token-exchange")

/** Domain B's side: the access token request with the JWT authorization grant (RFC 10092 section 2.4). */
lazy val jwtGrant = project
  .in(file("modules/jwt-grant"))
  .dependsOn(clientAuthentication % withTests)
  .settings(name := "identity-authz-chaining-jwt-grant")

/** The client in domain A that chains to domain B (RFC 10092 section 2.1). */
lazy val chainingClient = project
  .in(file("modules/chaining-client"))
  .dependsOn(core % withTests)
  .settings(name := "identity-authz-chaining-chaining-client")

/** The formats both servers read their configuration in: the registrations file and the signing key. */
lazy val authorizationServer = project
  .in(file("modules/authorization-server"))
  .dependsOn(tokenExchange % withTests, jwtGrant % withTests)
  .settings(
    name           := "identity-authz-chaining-authorization-server",
    publish / skip := true,
    // The tests check that production refuses the keys and secrets published there.
    Test / unmanagedResourceDirectories += (ThisBuild / baseDirectory).value / "deploy" / "local",
    libraryDependencies ++= Seq(jsonMacros, munit % Test)
  )

/** What the repositories on PostgreSQL share, whatever the database library: the tables, and the checks that turn a row
  * into a registration.
  */
lazy val postgres = project
  .in(file("modules/postgres"))
  .dependsOn(tokenExchange % withTests, jwtGrant % withTests)
  .settings(postgresTestJvm)
  .settings(
    name := "identity-authz-chaining-postgres",
    libraryDependencies ++= postgresTests
  )

// ---- cats-effect, http4s and log4cats ----

lazy val catsCore = project
  .in(file("modules/cats/core"))
  .dependsOn(core % withTests)
  .settings(
    name := "identity-authz-chaining-cats-core",
    libraryDependencies ++= Seq(catsEffect) ++ catsTests
  )

lazy val catsClientAuthentication = project
  .in(file("modules/cats/client-authentication"))
  .dependsOn(clientAuthentication % withTests, catsCore % withTests)
  .settings(
    name := "identity-authz-chaining-cats-client-authentication",
    libraryDependencies ++= catsTests
  )

lazy val catsTokenExchange = project
  .in(file("modules/cats/token-exchange"))
  .dependsOn(tokenExchange % withTests, catsClientAuthentication % withTests)
  .settings(
    name := "identity-authz-chaining-cats-token-exchange",
    libraryDependencies ++= catsTests
  )

lazy val catsJwtGrant = project
  .in(file("modules/cats/jwt-grant"))
  .dependsOn(jwtGrant % withTests, catsClientAuthentication % withTests)
  .settings(
    name := "identity-authz-chaining-cats-jwt-grant",
    libraryDependencies ++= catsTests
  )

/** HTTP adapters, no server engine: outgoing calls and key fetching (`http.client`), and the token endpoint, metadata,
  * JWK Set and health routes (`http.server`). The app picks the engine that serves the routes.
  */
lazy val catsHttp = project
  .in(file("modules/cats/http"))
  .dependsOn(catsCore % withTests)
  .settings(
    name := "identity-authz-chaining-cats-http",
    libraryDependencies ++= Seq(
      http4sClient,
      http4sEmberClient,
      http4sDsl,
      log4catsCore,
      log4catsTesting % Test
    ) ++ catsTests
  )

/** The cats repositories on PostgreSQL, once with doobie and once with skunk. Only the app may depend on it. */
lazy val catsPostgres = project
  .in(file("modules/cats/postgres"))
  .dependsOn(postgres % withTests, catsTokenExchange % withTests, catsJwtGrant % withTests)
  .settings(postgresTestJvm)
  .settings(
    name := "identity-authz-chaining-cats-postgres",
    libraryDependencies ++= Seq(doobieCore, doobiePostgres, ironDoobie, skunk, ironSkunk) ++ catsTests
  )

/** Its caller passes the HTTP adapter from `catsHttp`. */
lazy val catsChainingClient = project
  .in(file("modules/cats/chaining-client"))
  .dependsOn(chainingClient % withTests, catsCore % withTests)
  .settings(
    name := "identity-authz-chaining-cats-chaining-client",
    libraryDependencies ++= catsTests
  )

/** The runnable authorization server on cats-effect and Ember: configuration, wiring and Main. It serves the token
  * exchange, the JWT grant or both, as its registrations file says.
  */
lazy val catsAuthorizationServer = project
  .in(file("modules/cats/authorization-server"))
  .enablePlugins(JavaAppPackaging, DockerPlugin)
  .dependsOn(
    authorizationServer % withTests,
    catsTokenExchange   % withTests,
    catsJwtGrant        % withTests,
    catsHttp            % withTests
  )
  .settings(serverApp)
  .settings(
    name := "authorization-server",
    libraryDependencies ++= Seq(http4sEmberServer, ciris, log4catsSlf4j, logback % Runtime) ++ catsTests
  )

/** End-to-end tests: the client chaining through both authorization servers over an in-memory network. */
lazy val catsIt = project
  .in(file("it/cats"))
  .dependsOn(
    catsChainingClient % withTests,
    catsHttp           % withTests,
    catsTokenExchange  % withTests,
    catsJwtGrant       % withTests
  )
  .settings(
    name           := "identity-authz-chaining-cats-it",
    publish / skip := true,
    libraryDependencies ++= Seq(log4catsTesting % Test) ++ catsTests
  )

// ---- ZIO and zio-http ----

lazy val zioCoreModule = project
  .in(file("modules/zio/core"))
  .dependsOn(core % withTests)
  .settings(
    name := "identity-authz-chaining-zio-core",
    libraryDependencies ++= Seq(zioCore) ++ zioTests
  )

lazy val zioClientAuthentication = project
  .in(file("modules/zio/client-authentication"))
  .dependsOn(clientAuthentication % withTests, zioCoreModule % withTests)
  .settings(
    name := "identity-authz-chaining-zio-client-authentication",
    libraryDependencies ++= zioTests
  )

lazy val zioTokenExchange = project
  .in(file("modules/zio/token-exchange"))
  .dependsOn(tokenExchange % withTests, zioClientAuthentication % withTests)
  .settings(
    name := "identity-authz-chaining-zio-token-exchange",
    libraryDependencies ++= zioTests
  )

lazy val zioJwtGrant = project
  .in(file("modules/zio/jwt-grant"))
  .dependsOn(jwtGrant % withTests, zioClientAuthentication % withTests)
  .settings(
    name := "identity-authz-chaining-zio-jwt-grant",
    libraryDependencies ++= zioTests
  )

/** The same HTTP adapters as `catsHttp`, on zio-http. */
lazy val zioHttpModule = project
  .in(file("modules/zio/http"))
  .dependsOn(zioCoreModule % withTests)
  .settings(
    name := "identity-authz-chaining-zio-http",
    libraryDependencies ++= Seq(zioHttp) ++ zioTests
  )

/** The ZIO repositories on PostgreSQL, once with Magnum and once with Quill. Only the app may depend on it. */
lazy val zioPostgres = project
  .in(file("modules/zio/postgres"))
  .dependsOn(postgres % withTests, zioTokenExchange % withTests, zioJwtGrant % withTests)
  .settings(postgresTestJvm)
  .settings(
    name := "identity-authz-chaining-zio-postgres",
    libraryDependencies ++= Seq(magnumZio, magnumPg, quillJdbcZio, postgresql) ++ zioTests
  )

/** Its caller passes the HTTP adapter from `zioHttpModule`. */
lazy val zioChainingClient = project
  .in(file("modules/zio/chaining-client"))
  .dependsOn(chainingClient % withTests, zioCoreModule % withTests)
  .settings(
    name := "identity-authz-chaining-zio-chaining-client",
    libraryDependencies ++= zioTests
  )

/** The runnable authorization server on ZIO and zio-http. It reads the same settings and registrations file as
  * `catsAuthorizationServer`.
  */
lazy val zioAuthorizationServer = project
  .in(file("modules/zio/authorization-server"))
  .enablePlugins(JavaAppPackaging, DockerPlugin)
  .dependsOn(
    authorizationServer % withTests,
    zioTokenExchange    % withTests,
    zioJwtGrant         % withTests,
    zioHttpModule       % withTests
  )
  .settings(serverApp)
  .settings(
    name := "authorization-server-zio",
    libraryDependencies ++= Seq(zioLoggingSlf4j, logback % Runtime) ++ zioTests
  )

/** The end-to-end tests of `catsIt`, on ZIO. */
lazy val zioIt = project
  .in(file("it/zio"))
  .dependsOn(
    zioChainingClient % withTests,
    zioHttpModule     % withTests,
    zioTokenExchange  % withTests,
    zioJwtGrant       % withTests
  )
  .settings(
    name           := "identity-authz-chaining-zio-it",
    publish / skip := true,
    libraryDependencies ++= zioTests
  )

lazy val root = project
  .in(file("."))
  .aggregate(core, clientAuthentication, tokenExchange, jwtGrant, chainingClient, authorizationServer, postgres)
  .aggregate(
    catsCore,
    catsClientAuthentication,
    catsTokenExchange,
    catsJwtGrant,
    catsHttp,
    catsPostgres,
    catsChainingClient,
    catsAuthorizationServer,
    catsIt
  )
  .aggregate(
    zioCoreModule,
    zioClientAuthentication,
    zioTokenExchange,
    zioJwtGrant,
    zioHttpModule,
    zioPostgres,
    zioChainingClient,
    zioAuthorizationServer,
    zioIt
  )
  .settings(
    name           := "identity-authz-chaining",
    publish / skip := true
  )
