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

// Modules. Business code depends on no I/O library; each technology is its own adapter module; only the app knows
// about everything (docs/adr/0012-modules-by-technology.md):
//
//   authorization-server (app) -> token-exchange, jwt-grant -> client-authentication -> core
//   authorization-server (app) -> http                                                -> core
//   chaining-client                                                                   -> core
//
// Inside a module: domain <- service <- adapters. Each module's tests may use the test kits of
// the modules it depends on ("test->test").

lazy val testDependencies = Seq(munit % Test, munitCatsEffect % Test)

// JSON codecs are derived while compiling, so the macros are not a run-time dependency. Only core (the protocol
// messages) and the app (the registrations file) derive codecs.
lazy val jsonMacros = jsoniterMacros % "compile-internal"

/** The shared domain and the pure services every role uses: value types, OAuth vocabulary, the token requests and
  * responses, metadata documents, JWT signing and checks, the ports, and the in-memory adapters. No I/O library.
  */
lazy val core = project
  .in(file("modules/core"))
  .settings(
    name := "identity-authz-chaining-core",
    libraryDependencies ++= Seq(catsEffect, jsoniterCore, jsonMacros, iron, nimbusJoseJwt) ++ testDependencies
  )

/** Client authentication at a token endpoint (RFC 6749 section 2.3, RFC 7523, RFC 10070). */
lazy val clientAuthentication = project
  .in(file("modules/client-authentication"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-client-authentication",
    libraryDependencies ++= testDependencies
  )

/** Domain A's side: the token exchange that issues the JWT authorization grant (RFC 10092 section 2.3). */
lazy val tokenExchange = project
  .in(file("modules/token-exchange"))
  .dependsOn(clientAuthentication % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-token-exchange",
    libraryDependencies ++= testDependencies
  )

/** Domain B's side: the access token request with the JWT authorization grant (RFC 10092 section 2.4). */
lazy val jwtGrant = project
  .in(file("modules/jwt-grant"))
  .dependsOn(clientAuthentication % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-jwt-grant",
    libraryDependencies ++= testDependencies
  )

/** HTTP adapters, no server engine: outgoing calls and key fetching (`http.client`), and the token endpoint, metadata,
  * JWK Set and health routes (`http.server`). The app picks the engine that serves the routes.
  */
lazy val http = project
  .in(file("modules/http"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-http",
    libraryDependencies ++= Seq(
      http4sClient,
      http4sEmberClient,
      http4sDsl,
      log4catsCore,
      log4catsTesting % Test
    ) ++ testDependencies
  )

/** The client in domain A that chains to domain B (RFC 10092 section 2.1). Its caller passes the HTTP adapter from
  * `http`.
  */
lazy val chainingClient = project
  .in(file("modules/chaining-client"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-chaining-client",
    libraryDependencies ++= testDependencies
  )

/** The runnable authorization server: configuration, wiring, the Ember server and Main. It serves the token exchange,
  * the JWT grant or both, as its registrations file says. `sbt authorizationServer/Docker/publishLocal` builds its
  * image (see docker-compose.yml).
  */
lazy val authorizationServer = project
  .in(file("modules/authorization-server"))
  .enablePlugins(JavaAppPackaging, DockerPlugin)
  .dependsOn(
    tokenExchange % "compile->compile;test->test",
    jwtGrant      % "compile->compile;test->test",
    http          % "compile->compile;test->test"
  )
  .settings(
    name           := "authorization-server",
    publish / skip := true,
    run / fork     := true,
    libraryDependencies ++= Seq(http4sEmberServer, ciris, log4catsSlf4j, logback % Runtime, jsonMacros) ++
      testDependencies,
    dockerBaseImage    := "eclipse-temurin:21-jre-noble",
    dockerExposedPorts := Seq(8080),
    dockerUpdateLatest := true,
    // Containers get a share of the host's memory, not all of it.
    Universal / javaOptions ++= Seq("-J-XX:MaxRAMPercentage=75", "-J-XX:+ExitOnOutOfMemoryError")
  )

/** End-to-end tests: the client chaining through both authorization servers over an in-memory network. */
lazy val it = project
  .in(file("it"))
  .dependsOn(
    chainingClient % "compile->compile;test->test",
    http           % "compile->compile;test->test",
    tokenExchange  % "compile->compile;test->test",
    jwtGrant       % "compile->compile;test->test"
  )
  .settings(
    name           := "identity-authz-chaining-it",
    publish / skip := true,
    libraryDependencies ++= Seq(log4catsTesting % Test) ++ testDependencies
  )

lazy val root = project
  .in(file("."))
  .aggregate(core, clientAuthentication, tokenExchange, jwtGrant, http, chainingClient, authorizationServer, it)
  .settings(
    name           := "identity-authz-chaining",
    publish / skip := true
  )
