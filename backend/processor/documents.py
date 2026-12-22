from elasticsearch_dsl import Document

from processor.elasticsearch_client import ensure_elasticsearch_dsl_connection

ensure_elasticsearch_dsl_connection()


class ArtifactDocument(Document):
    class Index:
        name = "mft"  # replace with your actual index name

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for key, value in kwargs.items():
            setattr(self, key, value)
