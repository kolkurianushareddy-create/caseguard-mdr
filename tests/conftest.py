import pytest
from database.db import Repository
from core.ingestion import load_demo
from core.ioc_analyzer import load_intel

@pytest.fixture
def demo(): return (*load_demo(),load_intel())

@pytest.fixture
def repo(tmp_path):
    r=Repository(tmp_path/'test.sqlite3');r.initialize();return r
