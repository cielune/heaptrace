"""heaptrace_analyze : analyseur de journaux heaptrace.

Rejoue un journal produit par le traceur C, reconstruit l'état du tas, détecte
les anomalies et calcule des métriques. Aucune dépendance externe.
"""

__version__ = "0.2.0"

# Version du format de journal que cet analyseur sait lire ("# heaptrace v1 ...").
LOG_FORMAT_VERSION = 1
