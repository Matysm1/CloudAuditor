# Cloud Misconfiguration Auditor

Outil d'audit de sécurité pour Azure : il lit la configuration réelle d'un abonnement, la compare à des règles de sécurité et affiche les mauvaises configurations avec leur sévérité et la correction recommandée. Il fonctionne en **lecture seule** : l'audit ne modifie jamais le compte analysé.

> Même principe que Prowler ou Scout Suite, en version réduite : 4 contrôles, un seul abonnement Azure, projet pédagogique.

![Aperçu de l'outil : 3 problèmes détectés](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/apercu-outil.png)

*L'outil après un scan : 1 problème Critique, 1 Élevé et 1 Moyen, détectés sur le compte Azure de test.*

## Pourquoi

Les mauvaises configurations (stockage public, port SSH ouvert, chiffrement désactivé) sont l'une des causes les plus fréquentes de fuites de données dans le cloud. Cet outil les repère avant un attaquant.

## Architecture

```
Azure → collecteur Python → inventory.json → auditeur C# → report.json → interface Python
        (lit les réglages)   (contrat)        (règles + score)             (tableau + boutons)
```

| Composant | Langage | Rôle |
|---|---|---|
| `collector-python/collect.py` | Python | Se connecte à Azure (session `az login`) et écrit `inventory.json` |
| `CloudAuditor/` | C# (.NET 10) | Charge l'inventaire, exécute les contrôles, attribue la sévérité, écrit `report.json` |
| `CloudAuditor/viewer.py` | Python (tkinter) | Affiche le rapport et propose les boutons Rescan, Break, Fix et Delete all |

Les deux programmes ne s'appellent pas entre eux : ils échangent uniquement le fichier JSON. Chaque contrôle est une classe qui implémente `ISecurityCheck`, donc ajouter une règle revient à ajouter un fichier. Un contrôle qui plante n'arrête pas l'analyse : l'erreur est consignée dans le rapport.

## Contrôles

| Contrôle | Domaine | Détecte | Sévérité |
|---|---|---|---|
| `PublicStorageCheck` | Stockage | Accès public aux blobs activé | Critique |
| `OpenNsgRuleCheck` | Réseau | SSH (22), RDP (3389) ou tous les ports ouverts à Internet | Élevée |
| `IamCheck` | Identité | Plus de 3 rôles Owner au niveau de l'abonnement | Élevée |
| `EncryptionCheck` | Données | HTTPS non obligatoire, disque non chiffré | Moyenne |

Les 4 contrôles s'exécutent à chaque scan, mais un contrôle qui ne trouve rien n'affiche aucune ligne.

## Structure du projet

```
CloudAuditor/
├── CloudAuditor/            Application C# (Models, Checks, Reports, Scanner, Program.cs, viewer.py)
├── CloudAuditor.Tests/      Tests unitaires xUnit
├── collector-python/        collect.py
├── docs/                    Captures d'écran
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
2. Ouvrir la solution dans Visual Studio, vérifier que le projet de démarrage est `CloudAuditor`, puis appuyer sur **F5**.
3. F5 lance le collecteur, l'auditeur, puis la fenêtre de résultats. Si le collecteur échoue, l'outil bascule sur `inventory.sample.json` ; la ligne *Source* de la fenêtre indique le fichier utilisé.

La fenêtre propose quatre boutons :

| Bouton | Action |
|---|---|
| **Rescan** | Relit la configuration d'Azure et met à jour les résultats (lecture seule) |
| **Break** | Crée les ressources non sécurisées de test |
| **Fix** | Applique les corrections |
| **Delete all** | Supprime le groupe de ressources de test (après confirmation) |

Seuls Break, Fix et Delete all modifient Azure, et uniquement le groupe `rg-auditor-test`. Azure met parfois une à quelques minutes à appliquer un changement ou une suppression : relancer **Rescan** après un court délai.

## Environnement de test

Un abonnement neuf est vide, et auditer le compte d'un tiers sans autorisation n'est pas permis : l'outil est donc testé sur des ressources créées volontairement dans un groupe dédié. Les boutons **Break** et **Fix** exécutent les commandes suivantes (région `spaincentral` : l'offre Azure for Students limite les régions) :

```
az group create --name rg-auditor-test --location francecentral
az storage account create --name auditortest12345 --resource-group rg-auditor-test --location spaincentral --sku Standard_LRS --allow-blob-public-access true --https-only false
az network nsg create --resource-group rg-auditor-test --name web-nsg --location spaincentral
az network nsg rule create --resource-group rg-auditor-test --nsg-name web-nsg --name allow-ssh --priority 100 --access Allow --direction Inbound --protocol Tcp --destination-port-ranges 22 --source-address-prefixes "*"
```

Correction :

```
az storage account update --name auditortest12345 --resource-group rg-auditor-test --allow-blob-public-access false --https-only true
az network nsg rule delete --resource-group rg-auditor-test --nsg-name web-nsg --name allow-ssh
```

Nettoyage à la fin :

```
az group delete --name rg-auditor-test --yes
```

## Captures d'écran

Chaque résultat de l'outil correspond à un réglage réel visible dans le portail Azure.

### 1. L'abonnement testé

![Abonnement Azure for Students](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/abonnement-azure.png)

Abonnement Azure for Students, statut actif, notre rôle est Owner et le coût actuel est de 0,00 $. L'outil analyse l'abonnement auquel la session `az login` donne accès.

### 2. Le groupe de ressources de test

![Contenu de rg-auditor-test](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/groupe-ressources.png)

Le groupe `rg-auditor-test` contient un compte de stockage (`auditortest12345`) et un groupe de sécurité réseau (`web-nsg`), tous deux en Spain Central.

### 3. Le compte de stockage non sécurisé

![Configuration du compte de stockage](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/stockage-configuration.png)

Deux réglages dangereux correspondent à des contrôles : **Allow Blob anonymous access : Enabled** (stockage public, Critique) et **Secure transfer required : Disabled** (HTTPS non obligatoire, Moyenne). L'accès par clé au compte est aussi activé : c'est un paramètre que l'outil ne vérifie pas encore.

### 4. Le groupe de sécurité réseau

![Liste des groupes de sécurité réseau](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/nsg-liste.png)

`web-nsg` joue le rôle de pare-feu pour les ressources auxquelles il est associé.

### 5. La règle SSH ouverte à tous

![Règles entrantes de web-nsg](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/nsg-regles-entrantes.png)

La règle `allow-ssh` (priorité 100) autorise TCP sur le port 22 depuis n'importe quelle source (*Any*) : c'est ce que détecte le contrôle des règles réseau (sévérité Élevée). Les règles 65000, 65001 et 65500 sont les règles par défaut d'Azure, que le collecteur ne lit pas.

### 6. Le résultat du scan

![Résultat du scan](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/apercu-outil.png)

Source : `inventory.json`, donc des données réelles. Les trois lignes correspondent aux captures 3 et 5 : stockage public, SSH ouvert et HTTPS non obligatoire.

### 7. Pourquoi le contrôle IAM ne signale rien

![Contrôle d'accès IAM](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/iam-roles.png)

L'abonnement ne compte qu'une attribution du rôle Owner. La règle se déclenche à partir de quatre, donc aucun résultat. L'autre attribution est un administrateur des accès hérité de la racine du tenant (nom masqué), qui n'est pas compté.

### 8. Le service Azure Disks

![Service Azure Disks](https://raw.githubusercontent.com/Matysm1/CloudAuditor/main/docs/azure-disks.png)

Le contrôle de chiffrement vérifie aussi les disques managés. Aucune machine virtuelle ni aucun disque n'a été créé pour limiter les coûts : ce volet n'a donc rien à signaler dans l'environnement de test (il est testé sur le fichier d'exemple).

## Démonstration

1. **Break** : attendre que les 3 problèmes apparaissent.
2. Montrer les réglages correspondants dans le portail Azure (captures 3 et 5).
3. **Fix**, puis **Rescan** après une minute : 0 résultat, l'outil affiche « No issues found ».

Le résultat change dès que la configuration Azure change, ce qui montre que l'outil lit l'état réel du compte.

## Tests

`Test → Run All Tests` dans Visual Studio : 6 tests xUnit sur les contrôles de stockage public, de règles réseau et de propriétaires, chacun avec un cas détecté et un cas sain. Le contrôle de chiffrement n'a pas encore de test dédié.

## Limites

- 4 contrôles, un seul abonnement, Azure uniquement
- Seuls les ports 22, 3389 et « tous les ports » sont surveillés
- Ne vérifie pas la version minimale de TLS (le compte de test utilise TLS 1.0), l'accès par clé au compte de stockage ni la journalisation
- Le seuil de 3 Owners est un choix de notre part, pas une norme
- Le collecteur utilise la session `az login` de l'utilisateur ; en production, utiliser une identité en lecture seule (rôle *Reader*)
- L'outil donne un instantané et ne compare pas deux scans

## Pistes d'amélioration

- Contrôles supplémentaires (version TLS, accès par clé, journalisation, Key Vault)
- Historique des scans pour suivre l'évolution de la configuration
- Prise en charge d'AWS via un second collecteur (même format `inventory.json`)

