# Cloud Misconfiguration Auditor

Outil d'audit de sécurité pour Azure : il lit la configuration réelle d'un compte cloud, la compare à des règles de sécurité et affiche les mauvaises configurations avec leur sévérité et leur correction. Il fonctionne en **lecture seule** (il ne modifie jamais le compte).

> Même principe que Prowler ou Scout Suite, en version réduite : 4 contrôles, un seul abonnement Azure, projet pédagogique.

## Pourquoi

Les mauvaises configurations (stockage public, port SSH ouvert, chiffrement désactivé) sont l'une des premières causes de fuites de données dans le cloud. Cet outil les détecte avant un attaquant.

## Architecture

```
Azure → collecteur Python → inventory.json → auditeur C# → report.json → interface Python
        (lit les réglages)   (contrat)        (règles + score)             (tableau + boutons)
```

| Composant | Langage | Rôle |
|---|---|---|
| `collector-python/collect.py` | Python | Se connecte à Azure (session `az login`) et écrit `inventory.json` |
| `CloudAuditor/` | C# (.NET 10) | Charge l'inventaire, exécute les contrôles, calcule la sévérité, écrit `report.json` |
| `CloudAuditor/viewer.py` | Python (tkinter) | Affiche le rapport dans une fenêtre |

Chaque contrôle est une classe qui implémente `ISecurityCheck` : ajouter une règle revient à ajouter un fichier. Un contrôle qui plante n'arrête pas l'analyse (l'erreur est consignée dans le rapport).

## Contrôles

| Contrôle | Domaine | Détecte | Sévérité |
|---|---|---|---|
| `PublicStorageCheck` | Stockage | Accès public aux blobs activé | Critique |
| `OpenNsgRuleCheck` | Réseau | SSH (22), RDP (3389) ou tous les ports ouverts à Internet | Élevée |
| `IamCheck` | Identité | Plus de 3 rôles Owner au niveau de l'abonnement | Élevée |
| `EncryptionCheck` | Données | HTTPS non obligatoire, disque non chiffré | Moyenne |

## Structure du projet

```
CloudAuditor/
├── CloudAuditor/            Application C# (Models, Checks, Reports, Scanner, Program.cs, viewer.py)
├── CloudAuditor.Tests/      Tests unitaires xUnit
├── collector-python/        collect.py
└── README.md
```

## Prérequis

- Visual Studio avec le SDK .NET 10
- Python 3.12+ et les paquets Azure :
  ```
  pip install azure-identity azure-mgmt-storage azure-mgmt-network azure-mgmt-authorization azure-mgmt-compute
  ```
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli-windows), puis `az login`
- Un abonnement Azure (Azure for Students convient)

## Utilisation

1. Dans `collector-python/collect.py`, remplacer la valeur de `SUB` par l'ID de votre abonnement (`az account show`).
2. Ouvrir la solution dans Visual Studio et appuyer sur **F5**.
3. F5 lance le collecteur, l'auditeur, puis la fenêtre de résultats. Si le collecteur échoue, l'outil bascule sur `inventory.sample.json` (la ligne *Source* indique le fichier utilisé).

Le code de sortie de l'auditeur est `1` s'il y a au moins un résultat de sévérité Élevée ou Critique, sinon `0`.

## Environnement de test

Créer volontairement des ressources non sécurisées (région `spaincentral` : l'offre Azure for Students limite les régions) :

```
az group create --name rg-auditor-test --location francecentral
az storage account create --name auditortest12345 --resource-group rg-auditor-test --location spaincentral --sku Standard_LRS --allow-blob-public-access true --https-only false
az network nsg create --resource-group rg-auditor-test --name web-nsg --location spaincentral
az network nsg rule create --resource-group rg-auditor-test --nsg-name web-nsg --name allow-ssh --priority 100 --access Allow --direction Inbound --protocol Tcp --destination-port-ranges 22 --source-address-prefixes "*"
```

Corriger puis relancer l'analyse :

```
az storage account update --name auditortest12345 --resource-group rg-auditor-test --allow-blob-public-access false --https-only true
az network nsg rule delete --resource-group rg-auditor-test --nsg-name web-nsg --name allow-ssh
```

Nettoyer à la fin :

```
az group delete --name rg-auditor-test --yes
```

## Démonstration

| Avant correction | Après correction |
|---|---|
 <img width="1308" height="735" alt="before png" src="https://github.com/user-attachments/assets/0de6b785-7e90-4413-8e88-a1de9a2c0de6" />
<img width="1300" height="730" alt="after png" src="https://github.com/user-attachments/assets/f86edac9-2453-44cc-9f70-6e1fed8ccae7" />


## Tests

`Test → Run All Tests` dans Visual Studio (6 tests xUnit sur les contrôles : cas détecté et cas sain).

## Limites

- 4 contrôles, un seul abonnement, pas de multi-cloud
- Le contrôle IAM compte les Owner au niveau abonnement uniquement
- Les disques et les versions TLS ne sont pas tous couverts
- Le collecteur utilise la session `az login` de l'utilisateur ; en production, utiliser une identité en lecture seule (rôle *Reader*)

## Pistes d'amélioration

- Contrôles supplémentaires (journalisation, version TLS minimale, Key Vault)
- Prise en charge d'AWS via un second collecteur (même format `inventory.json`)
- Export HTML/PDF du rapport
