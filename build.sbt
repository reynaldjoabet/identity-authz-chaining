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
// Setting it also keeps the paths right if the compiler ever runs from another folder.
ThisBuild / semanticdbOptions ++= Seq("-sourceroot", (ThisBuild / baseDirectory).value.getAbsolutePath)

// Modules, one per role, so that each user depends only on what it runs. Dependencies point one way:
//   client                                 -> core
//   authorization-server-a, -b -> server   -> core
// Each module's tests may use the test kits of the modules it depends on ("test->test").

lazy val testDependencies = Seq(munit % Test, munitCatsEffect % Test)

// JSON codecs are derived while compiling, so the macros are not a run-time dependency of any module.
lazy val jsonMacros = jsoniterMacros % "compile-internal"

/** The protocol every role shares: value types, OAuth vocabulary, the token requests and responses, metadata
  * documents, JWT handling and outgoing HTTP.
  */
lazy val core = project
  .in(file("modules/core"))
  .settings(
    name := "identity-authz-chaining-core",
    libraryDependencies ++= Seq(
      catsEffect,
      http4sClient,
      http4sEmberClient,
      jsoniterCore,
      jsonMacros,
      iron,
      nimbusJoseJwt
    ) ++ testDependencies
  )

/** What both authorization servers need: client authentication, key resolution, replay protection, metadata and the
  * http4s routes.
  */
lazy val server = project
  .in(file("modules/server"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-server",
    libraryDependencies ++= Seq(http4sDsl, log4catsCore, jsonMacros, log4catsTesting % Test) ++ testDependencies
  )

/** Domain A's authorization server: the token exchange that issues the JWT authorization grant (RFC 10092 section
  * 2.3).
  */
lazy val authorizationServerA = project
  .in(file("modules/authorization-server-a"))
  .dependsOn(server % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-authorization-server-a",
    libraryDependencies ++= Seq(jsonMacros) ++ testDependencies
  )

/** Domain B's authorization server: the access token request with the JWT authorization grant (RFC 10092 section
  * 2.4).
  */
lazy val authorizationServerB = project
  .in(file("modules/authorization-server-b"))
  .dependsOn(server % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-authorization-server-b",
    libraryDependencies ++= Seq(jsonMacros) ++ testDependencies
  )

/** The client in domain A that chains to domain B (RFC 10092 section 2.1). */
lazy val client = project
  .in(file("modules/client"))
  .dependsOn(core % "compile->compile;test->test")
  .settings(
    name := "identity-authz-chaining-client",
    libraryDependencies ++= Seq(http4sClient, jsonMacros) ++ testDependencies
  )

/** End-to-end tests: the client chaining through both authorization servers over an in-memory network. Not published.
  */
lazy val tests = project
  .in(file("tests"))
  .dependsOn(
    client               % "compile->compile;test->test",
    authorizationServerA % "compile->compile;test->test",
    authorizationServerB % "compile->compile;test->test"
  )
  .settings(
    name           := "identity-authz-chaining-tests",
    publish / skip := true,
    libraryDependencies ++= Seq(log4catsTesting % Test) ++ testDependencies
  )

lazy val root = project
  .in(file("."))
  .aggregate(core, server, authorizationServerA, authorizationServerB, client, tests)
  .settings(
    name           := "identity-authz-chaining",
    publish / skip := true
  )
