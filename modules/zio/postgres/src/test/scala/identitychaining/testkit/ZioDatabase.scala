package identitychaining.testkit

import com.augustnagro.magnum.magzio.TransactorZIO
import io.getquill.SnakeCase
import io.getquill.jdbczio.Quill
import java.sql.Connection
import javax.sql.DataSource
import zio.{RLayer, Scope, Tag, URIO, ZIO, ZLayer}

/** A repository on a database of its own that holds what `write` wrote, or why the database refused that. */
object ZioDatabase {

  def magnum[A: Tag](write: Connection => Unit)(repository: RLayer[TransactorZIO, A]): URIO[Scope, Either[String, A]] =
    database(write)(TransactorZIO.layer >>> repository)

  def quill[A: Tag](write: Connection => Unit)(
      repository: RLayer[Quill.Postgres[SnakeCase], A]
  ): URIO[Scope, Either[String, A]] =
    database(write)(Quill.Postgres.fromNamingStrategy(SnakeCase) >>> repository)

  private def database[A: Tag](write: Connection => Unit)(
      repository: RLayer[DataSource, A]
  ): URIO[Scope, Either[String, A]] =
    (for {
      db <- ZIO.acquireRelease(ZIO.attemptBlocking(TestDatabase.create()))(db => ZIO.attemptBlocking(db.drop()).orDie)
      written <- ZIO.attemptBlocking(db.write(write))
      result  <- written match {
        case Left(refused) => ZIO.left(refused)
        case Right(())     => (ZLayer.succeed(db.dataSource) >>> repository).build.map(env => Right(env.get[A]))
      }
    } yield result).orDie
}
