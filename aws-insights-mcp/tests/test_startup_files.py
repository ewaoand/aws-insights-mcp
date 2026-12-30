"""Nothing is written to the project directory: the runtime's file system is read-only."""



from aws_insights_mcp.billing import logging_utils, sql_utils


def test_logs_go_to_stderr_only_and_never_to_a_file(monkeypatch, capsys):
    """No log file and no log directory: the runtime's file system is read-only."""

    def refuse(*args, **kwargs):
        raise AssertionError('logging must not create directories or files')

    import builtins
    import pathlib

    monkeypatch.setattr(pathlib.Path, 'mkdir', refuse)
    monkeypatch.setattr(builtins, 'open', refuse)

    logging_utils.configure_logging()
    logging_utils.logger.info('written to stderr')

    assert 'written to stderr' in capsys.readouterr().err


def test_session_database_is_created_in_the_temporary_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(sql_utils, '_SESSION_DB_PATH', None)
    monkeypatch.setattr(sql_utils.tempfile, 'gettempdir', lambda: str(tmp_path))

    path = sql_utils.get_session_db_path()

    assert path.startswith(str(tmp_path / 'aws-insights-mcp-sessions'))
    assert sql_utils.os.path.exists(path) is False  # created lazily, when first used
    sql_utils.cleanup_session_db()
