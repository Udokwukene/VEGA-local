import chromadb
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "vega_data", "chromadb")

client = chromadb.PersistentClient(path=DB_PATH)
collection = client.get_or_create_collection(name="vega_knowledge")


def add_knowledge(doc_id, text, metadata={}):
    collection.upsert(
        documents=[text],
        metadatas=[metadata],
        ids=[doc_id]
    )


def query_knowledge(query, n_results=2):
    results = collection.query(
        query_texts=[query],
        n_results=n_results
    )

    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]

    structured = []

    for i in range(len(docs)):
        structured.append({
            "text": docs[i],
            "metadata": metas[i] if i < len(metas) else {}
        })

    return structured


def count_documents():
    return collection.count()