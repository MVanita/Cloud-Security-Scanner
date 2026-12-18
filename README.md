# Cloud Security Scanner — Terraform & Scaleway

## 1. Présentation

Cloud Security Scanner est un projet de détection de mauvaises configurations
de sécurité dans des fichiers Infrastructure as Code (IaC) Terraform pour
Scaleway.

Le projet compare deux outils d'analyse statique, Checkov et KICS, à l'aide
de règles personnalisées adaptées aux configurations Scaleway utilisées
dans ce laboratoire.

L'objectif est de détecter les risques avant un éventuel déploiement,
sans créer de ressources sur le cloud.

## 2. Risques étudiés

Le prototype vérifie deux risques :

- **SCL-SSH-001 — SSH exposé à Internet** :
  une règle entrante autorise TCP/22 depuis `0.0.0.0/0`.
- **SCL-POLICY-001 — Politique entrante permissive** :
  la politique entrante par défaut est configurée sur `accept`.

Ces contrôles sont des exemples ciblés. Ils ne constituent pas un audit
exhaustif de la sécurité d'une infrastructure Scaleway.

## 3. Architecture

- **Terraform** décrit les configurations d'infrastructure.
- **Scaleway Terraform Provider** fournit les ressources Scaleway.
- **Checkov** exécute les contrôles personnalisés écrits en Python.
- **KICS** exécute les requêtes personnalisées écrites en Rego.
- **Python** lit les rapports JSON, normalise les résultats et produit
  un rapport consolidé ainsi qu'un résumé CSV.

## 4. Scénarios de test

| Scénario | Configuration attendue | Risques attendus |
|---|---|---:|
| `secure` | Politique entrante `drop`, SSH non ouvert à tous | 0 |
| `vulnerable` | Politique entrante `accept`, SSH ouvert à tous | 2 |
| `mixed` | Politique entrante `drop`, mais SSH ouvert à tous | 1 |

Un risque détecté par Checkov et KICS est compté une seule fois dans
le rapport consolidé si les deux outils identifient le même type de risque
sur la même ressource.

## 5. Organisation du dépôt

```text
cloud-security-scanner/
├── aggregator/
│   └── main.py
├── custom_checks/
│   └── checkov/
│       ├── ScalewayPublicSSH.py
│       └── ScalewayPermissiveInboundPolicy.py
├── custom_queries/
│   └── terraform/
│       └── scaleway/
│           ├── public_ssh/
│           │   ├── query.rego
│           │   └── metadata.json
│           └── permissive_inbound_policy/
│               ├── query.rego
│               └── metadata.json
├── results/
│   ├── checkov/
│   ├── kics/
│   └── aggregated/
└── terraform/
    ├── secure/
    │   └── main.tf
    ├── vulnerable/
    │   └── main.tf
    └── mixed/
        └── main.tf
```

## 6. Prérequis

- Python et un environnement virtuel avec Checkov installé.
- Docker fonctionnel.
- Terraform installé si l'on veut initialiser et valider les configurations.
- Les outils et versions réellement installés sont à relever au moment
  de l'exécution ; le laboratoire a notamment été testé avec KICS 2.2.0.

Activer l'environnement Python :

```bash
source .venv/bin/activate
```

## 7. Exécuter les analyses

### 7.1. Checkov

Depuis la racine du projet :

```bash
mkdir -p results/checkov

for scenario in secure vulnerable mixed; do
  checkov \
    -f "terraform/$scenario/main.tf" \
    --framework terraform \
    --external-checks-dir custom_checks/checkov \
    --output json \
    > "results/checkov/${scenario}.json"
done
```

### 7.2. KICS

```bash
for scenario in secure vulnerable mixed; do
  sudo docker run --rm \
    -v "$PWD:/workspace" \
    checkmarx/kics:latest \
    scan \
    -p "/workspace/terraform/$scenario" \
    -q /workspace/custom_queries \
    --report-formats json \
    --output-path "/workspace/results/kics/two-rules-final-$scenario"
done
```

L'option `-q` utilise les requêtes personnalisées du projet.
Vérifier `queries_failed_to_execute` dans chaque rapport : il doit être nul
pour que l'exécution soit considérée comme réussie.

### 7.3. Agréger les résultats

Après avoir généré les rapports Checkov et KICS :

```bash
python3 aggregator/main.py
```

Les fichiers consolidés sont produits ici :

- `results/aggregated/report.json`
- `results/aggregated/summary.csv`

Le rapport indique les résultats par outil, les risques consolidés,
les sources des détections et les éventuelles erreurs ou contrôles absents.

## 8. Résultats attendus

| Scénario | Checkov | KICS | Risques consolidés |
|---|---|---|---:|
| `secure` | PASSED | PASSED | 0 |
| `vulnerable` | FAILED | FAILED | 2 |
| `mixed` | FAILED | FAILED | 1 |

Il s'agit des résultats attendus pour les deux contrôles personnalisés
de ce laboratoire, pas d'une preuve que les scénarios sans détection
ne contiennent aucune autre vulnérabilité.

## 9. Validation Terraform

La validation de la syntaxe et du schéma du fournisseur est distincte
de l'analyse de sécurité. Pour vérifier chaque scénario :

```bash
for scenario in secure vulnerable mixed; do
  echo "=== Terraform : $scenario ==="
  terraform -chdir="terraform/$scenario" init -backend=false
  terraform -chdir="terraform/$scenario" validate
done
```

Cette procédure initialise localement les répertoires Terraform et valide
les configurations ; elle ne déploie pas d'infrastructure.

**Ne pas exécuter `terraform apply` dans le cadre de ces tests statiques.**

## 10. Limites

- La détection couvre les deux risques définis dans les règles personnalisées.
- Une absence de résultat ne signifie pas que toute l'infrastructure est sûre.
- Les variantes de représentation Terraform, les ressources non couvertes et
  les nouvelles règles devront être testées avant toute extension.
- Les règles doivent être adaptées et validées si les configurations, le
  fournisseur ou les versions des scanners changent.
- Les rapports doivent être examinés avec leurs compteurs d'erreurs ; un
  scanner qui n'a pas exécuté une règle ne peut pas être considéré comme
  ayant validé la configuration.

## 11. Améliorations possibles

- Ajouter des règles pour d'autres mauvaises configurations cloud.
- Étendre les contrôles à des manifestes Kubernetes.
- Créer des tests automatisés de non-régression pour chaque règle.
- Ajouter une comparaison détaillée des écarts entre les scanners.
- Intégrer les analyses à un pipeline CI/CD.
- Ajouter une politique de sévérité et une documentation de remédiation.

## 12. Sécurité du laboratoire

Les scénarios sont des exemples de configuration destinés à l'analyse
statique. Aucun déploiement cloud n'est nécessaire.

Ne jamais versionner de clés d'accès, de secrets, de fichiers d'état
Terraform ou de fichiers de variables contenant des données sensibles.
