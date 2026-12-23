package identitychaining.testkit

import cats.effect.{IO, Resource}
import java.sql.Connection
import org.typelevel.doobie.Transactor
import org.typelevel.otel4s.metrics.MeterProvider
import org.typelevel.otel4s.trace.TracerProvider
import skunk.Session

/** A repository on a database of its own that holds what `write` wrote, or why the database refused that. */
object CatsDatabase {
  private given TracerProvider[IO] = TracerProvider.noop
  private given MeterProvider[IO]  = MeterProvider.noop

  def doobie[A](write: Connection => Unit)(repository: Transactor[IO] => A): Resource[IO, Either[String, A]] =
    database(write) { db =>
      Resource.eval(IO.executionContext).map(ec => repository(Transactor.fromDataSource[IO](db.dataSource, ec)))
    }

  def skunk[A](write: Connection => Unit)(repository: Resource[IO, Session[IO]] => A): Resource[IO, Either[String, A]] =
    database(write) { db =>
      Session
        .Builder[IO]
        .withHost(db.host)
        .withPort(db.port)
        .withUserAndPassword(db.user, db.password)
        .withDatabase(db.name)
        .pooled(2)
        .map(repository)
    }

  private def database[A](write: Connection => Unit)(
      repository: TestDatabase => Resource[IO, A]
  ): Resource[IO, Either[String, A]] =
    for {
      db      <- Resource.make(IO.blocking(TestDatabase.create()))(db => IO.blocking(db.drop()))
      written <- Resource.eval(IO.blocking(db.write(write)))
      result  <- written match {
        case Left(refused) => Resource.pure[IO, Either[String, A]](Left(refused))
        case Right(())     => repository(db).map(Right(_))
      }
    } yield result
}
