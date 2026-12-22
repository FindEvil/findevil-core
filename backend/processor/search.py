from elasticsearch_dsl import Search

from processor.elasticsearch_client import ensure_elasticsearch_dsl_connection

ensure_elasticsearch_dsl_connection()


def search_artifacts(query=None):
    s = Search(index="mftt").extra(size=1000)  # Adjust size as needed
    if query:
        s = s.query("multi_match", query=query, fields=["*"])
    return s.execute()
