"""graph — Grafo de ataque de morocho (sobre la MISMA redteamai.db, sin Neo4j).

Nodos = entidades descubiertas en el pentest (host, endpoint, param, credential, token, secret, user,
role, finding, ...). Aristas = relaciones ("finding A EXPONE token T", "token T AUTENTICA_COMO user U",
"user U ALCANZA path admin"). Sirve para ENCADENAR: en vez de hallazgos planos, el motor puede preguntar
"¿hay un camino desde este IDOR hasta admin?" y una búsqueda (BFS) sobre las aristas devuelve la cadena.

Aislado por engagement (tenant). Reusa la conexión de memory.store (journal DELETE, NUNCA WAL).
"""
from .store import (add_node, link, paths, neighbors, graph, summary,       # noqa: F401
                    NODE_TYPES, RELATIONS)
