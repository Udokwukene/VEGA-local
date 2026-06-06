import chromadb
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "vega_data", "chromadb")

try:
    client = chromadb.PersistentClient(path=DB_PATH)
    collection = client.get_or_create_collection(name="vega_knowledge")
except Exception as e:
    print(f"ChromaDB init error: {e}")
    client = None
    collection = None

def add_knowledge(doc_id, text, metadata={}):
    if not collection:
        print("ChromaDB not available")
        return
    try:
        collection.upsert(
            documents=[text],
            metadatas=[metadata],
            ids=[doc_id]
        )
    except Exception as e:
        print(f"Error adding knowledge {doc_id}: {e}")

def query_knowledge(query, n_results=1):
    if not collection:
        return ""
    try:
        results = collection.query(
            query_texts=[query],
            n_results=n_results
        )
        docs = results.get("documents", [[]])[0]
        return "\n\n".join(docs) if docs else ""
    except Exception as e:
        print(f"RAG query error: {e}")
        return ""

def count_documents():
    if not collection:
        return 0
    try:
        return collection.count()
    except Exception:
        return 0