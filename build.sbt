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

lazy val root = (project in file("."))
  .settings(
    name := "identity-authz-chaining",
    libraryDependencies ++= Seq(
      catsEffect,
      http4sDsl,
      http4sClient,
      http4sEmberClient,
      jsoniterCore,
      jsoniterMacros % "compile-internal",
      iron,
      log4catsCore,
      nimbusJoseJwt,
      munit           % Test,
      munitCatsEffect % Test,
      log4catsTesting % Test
    )
  )
