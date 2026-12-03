# Check-Boot

🇬🇧 [English version](README.md)

**Auteur :** Nephren ([github.com/NephVx2](https://github.com/NephVx2))
**Version :** 7.0.4
**Compatible :** Windows 10/11 — UEFI / BIOS Legacy — GPT / MBR — Windows PowerShell 5.1 et PowerShell 7
**Validé sur :** Windows 11 (build 26200), UEFI + GPT, installation en français, avec Windows PowerShell 5.1 et PowerShell 7. Le BIOS Legacy, les machines virtuelles, les autres langues de Windows et Windows 10 sont couverts par la logique du script et son `-SelfTest`, mais n'ont pas encore été exécutés sur de vraies machines.

---

## Sommaire

- [Présentation](#présentation)
- [Captures d'écran](#captures-décran)
- [Nouveautés de la v7](#nouveautés-de-la-v7)
- [Ce que le script vérifie](#ce-que-le-script-vérifie)
- [Prérequis](#prérequis)
- [Premier lancement (étape par étape)](#premier-lancement-étape-par-étape)
- [Utilisation](#utilisation)
- [Comprendre les résultats et le score](#comprendre-les-résultats-et-le-score)
- [Rapports générés](#rapports-générés)
- [Limites connues](#limites-connues)
- [Pourquoi c'est utile](#pourquoi-cest-utile)

---

## Présentation

Check-Boot est un script PowerShell de diagnostic, en lecture seule, qui audite en une seule exécution toute la chaîne de démarrage de Windows : firmware, BCD, Secure Boot (y compris la chaîne de certificats 2023), TPM, la vraie partition système EFI et ses fichiers de démarrage, pilotes chargés au démarrage, BitLocker, WinRE, la partition Recovery, la santé des disques, l'intégrité de l'image système, et le journal d'évènements de boot.

Les problèmes de démarrage sont en général invisibles jusqu'au jour où Windows ne démarre plus — et à ce moment-là, il est trop tard pour récupérer des éléments de diagnostic. Ce script est pensé pour être exécuté *avant* que cela n'arrive : sur une machine saine, il établit une baseline (hash de `winload.efi` et du `bootmgfw.efi` de l'ESP, taille/hash/nombre d'entrées de la DBX, historique du score) et signale tout ce qui semble anormal, avoir dérivé, ou être mal configuré — pour qu'une véritable panne de démarrage plus tard soit plus rapide à diagnostiquer, voire n'arrive jamais.

Il ne modifie jamais la configuration de démarrage, les variables du firmware ni aucun paramètre Windows. Les seuls fichiers qu'il écrit sont ses propres rapports et sa baseline.

Règle centrale de la v7 : **un `OK` n'est affiché que si la propriété a réellement été vérifiée.** Quand un contrôle ne peut pas être réalisé, la ligne indique `Not verified - <raison>` (statut `INFO`) et est comptée à part dans le résumé.

---

## Captures d'écran

<p align="center">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Boot/main/screenshots/01-banner-sysinfo.png" width="49%">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Boot/main/screenshots/04-banner-html.png" width="49%">
</p>

D'autres captures (section Secure Boot, le résumé final « Audit Complete », le tableau détaillé du rapport HTML, un avertissement Boot Log signalé) sont disponibles dans le [dossier screenshots](https://github.com/NephVx2/Check-Boot/tree/main/screenshots).

---

## Nouveautés de la v7

La v7 est issue d'un audit de la v6.1 fondé sur des preuves (chaque point a été démontré à partir du code et de rapports réels). La liste complète figure dans l'en-tête du script ; les principaux changements :

- **La vraie ESP est contrôlée.** `bootmgfw.efi` est lu sur la partition système EFI elle-même (via son chemin de volume, sans montage). La v6.x calculait le hash de la copie de `C:\Windows\Boot\EFI`, qui n'est plus le même fichier une fois le gestionnaire de démarrage signé 2023 déployé.
- **Chaîne Secure Boot 2023.** Windows UEFI CA 2023 dans la DB, KEK 2K CA 2023, l'état du servicing et le certificat intégré au gestionnaire de démarrage de l'ESP. L'ancien « BlackLotus protection : OK » (qui signifiait seulement « Secure Boot actif et DBX présente ») disparaît ; la révocation de la CA 2011 est explicitement indiquée comme *non vérifiée*.
- **Score honnête.** Un constat bloquant plafonne le score à 49 (CRITIQUE), toute erreur le plafonne à 79, et une même cause ne coûte plus plusieurs pénalités. La colonne « poids », jamais utilisée, est supprimée. **Les scores de la v6.x ne sont pas comparables** ; la tendance repart au deuxième run complet.
- **Analyse tolérante à la langue.** Les sorties de `sfc`/`dism` sont comparées après suppression des accents et des apostrophes typographiques, avec `CBS.log` comme seconde source indépendante de la langue. WinRE est lu dans `ReAgent.xml`, l'ordre de démarrage dans les GUID et les chemins littéraux de `bcdedit`.
- **Moins de fausses alertes.** Une santé de disque inconnue est `INFO` (et non une erreur), un volume ESP illisible est `INFO` (et non « 0 Mo »), une dérive de hash n'est un avertissement que si rien ne l'explique, un disque non chiffré est `INFO`, le démarrage rapide est `INFO`, une entrée firmware Linux orpheline n'est pas confondue avec une installation Linux.
- **Baseline plus sûre.** Ecriture atomique, copie `.bak`, corruption signalée, valeurs précédentes conservées quand un contrôle n'a pas pu s'exécuter, historique étendu uniquement par les runs complets.
- **Adapté aux exécutions automatiques.** Un run non interactif n'attend jamais de saisie, `-Silent` n'affiche aucune notification, et `-Category` ignore réellement les contrôles lents dont il n'a pas besoin.

---

## Ce que le script vérifie

| Catégorie | Ce qui est contrôlé |
|---|---|
| Système | Version/build Windows, heure du dernier démarrage et uptime, état de la baseline |
| Firmware | UEFI ou BIOS Legacy (via `GetFirmwareType`) |
| Disque | Style de la partition système (GPT/MBR) |
| BCD | Accessibilité via `bcdedit`, présence du Boot Manager, type de chargeur cohérent avec le firmware, nombre d'entrées de chargeur et d'objets BCD (seuils heuristiques) |
| Secure Boot | Activé / désactivé / Setup Mode / non pris en charge |
| TPM | Présence, version de la spécification (via `Win32_Tpm`), état activé et initialisé |
| EFI | ESP du disque système et son espace libre ; `bootmgfw.efi` sur l'ESP (SHA256, signature, signataire intégré) comparé à la copie source de Windows ; `winload.efi` (SHA256, signature) ; dérive par rapport à la baseline |
| Legacy BIOS | Présence de `winload.exe` (systèmes non-UEFI) |
| Clés Secure Boot | PK, DB, KEK, DBX (taille, SHA256, nombre d'entrées analysé, détection de régression), présence des certificats 2023 |
| Sécurité | Chaîne de certificats Secure Boot 2023, révocation du PCA 2011 (indiquée comme non vérifiée), VBS, HVCI |
| Pilotes boot | Signatures des pilotes BootStart et SystemStart, avec couverture (vérifiés / non résolus) et classes (non signé, modifié, chaîne non fiable, non vérifiable) |
| Fast Boot | Etat du démarrage rapide (informatif) |
| BitLocker | Protection du disque système : active / non activée / suspendue |
| WinRE | Etat de l'environnement de récupération, lu dans `ReAgent.xml` |
| Recovery | Partition Recovery référencée par WinRE (appariée par GUID ou par disque + offset) |
| SMART | Etat de santé de chaque disque physique, plus usure / température / erreurs non corrigées pour le disque de démarrage |
| Intégrité système | `SFC /verifyonly` et `DISM CheckHealth` ; `DISM ScanHealth` avec `-DeepScan` ou lorsque SFC signale une corruption |
| Boot Order | Position du Windows Boot Manager dans l'ordre de démarrage du firmware, chemin de `{bootmgr}` |
| Dual Boot | Entrées firmware Linux (et présence de leurs fichiers sur l'ESP) et partitions Linux sur les disques internes |
| Hackintosh | Entrées firmware OpenCore / Clover |
| Compatibilité Win11 | Si la disposition de démarrage est UEFI + GPT (TPM et Secure Boot sont rapportés dans leurs propres catégories) |
| Journal Boot | Erreurs Kernel-Boot récentes (7 jours), arrêts non planifiés (Event ID 41, 30 jours), bugchecks (Event ID 1001, 30 jours) |

Chaque contrôle reçoit un statut : `OK`, `WARNING`, `ERROR`, ou `INFO` (informatif, ou *non vérifié*).

---

## Prérequis

- Windows 10 ou 11
- Droits administrateur. Le script se relance lui-même via une invite UAC, avec le même moteur PowerShell, s'il est lancé depuis une session non élevée. Il doit pour cela être exécuté depuis un fichier `.ps1` enregistré.

---

## Premier lancement (étape par étape)

1. Copier `Check-Boot.ps1` sur la machine cible.

2. Ouvrir PowerShell (l'élévation n'est pas nécessaire pour le lancer — le script s'auto-élève lui-même via une invite UAC). Se placer dans le dossier contenant le script (adapter le chemin ; garder les guillemets s'il contient des espaces) :

   ```powershell
   cd "$HOME\Downloads"
   ```

3. **Débloquer le script** s'il a été téléchargé depuis Internet. Windows marque les fichiers téléchargés, et la politique d'exécution de PowerShell (`RemoteSigned`, par exemple) refuse de lancer un script marqué. Depuis le dossier du script :

   ```powershell
   Unblock-File .\Check-Boot.ps1
   ```

   Si PowerShell indique à la place que l'exécution de scripts est désactivée sur ce système (la politique par défaut de Windows est `Restricted`), autoriser d'abord les scripts pour le compte courant (le changement ne s'applique qu'à ce compte, pas à toute la machine) :

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

   Toujours bloqué ? Voir le [guide étape par étape](https://github.com/NephVx2/Script-blocked-Look-at-this).

4. Lancer d'abord le self-test — il ne demande aucune élévation, n'écrit aucun rapport et ne modifie rien sur le système (il utilise seulement un dossier temporaire qu'il supprime) :

   ```powershell
   .\Check-Boot.ps1 -SelfTest
   ```

   Exécute 100 assertions internes sur les fonctions d'analyse et de décision (scoring et plafonds, verdicts SFC/DISM en anglais, français et allemand, résolution des chemins de pilotes, entrées firmware, états Secure Boot et chaîne 2023, listes de signatures EFI, appariement WinRE, verdicts BitLocker et disques, gestion atomique de la baseline…). Code de sortie 0 = tout passe, 1 = au moins un échec.

5. Lancer l'analyse complète :

   ```powershell
   .\Check-Boot.ps1
   ```

   Compter environ 2 à 3 minutes : `SFC /verifyonly` prend l'essentiel de ce temps (à ignorer avec `-SkipSlowChecks` pour un passage rapide d'environ 20 secondes). `-DeepScan` ajoute environ une minute et demie pour `DISM /ScanHealth`. La console affiche en direct une ligne colorée par contrôle au fur et à mesure de chaque section.

6. Une fois terminé, la console affiche une boîte `SUMMARY` (totaux, score, évolution par rapport au dernier run complet) puis une boîte `AUDIT COMPLETE` avec une barre de score en caractères et les chemins des rapports générés.

7. Ouvrir le rapport HTML généré (le script propose de le faire automatiquement sauf avec `-Silent` ou en session non interactive) — regarder d'abord les liens des findings critiques en haut s'il y a des échecs, puis utiliser la barre de recherche et les filtres de statut pour le reste.

8. Aux **exécutions complètes suivantes**, les boîtes affichent en plus la tendance du score, et le rapport signale toute dérive des hash `winload.efi` / `bootmgfw.efi` que rien n'explique (aucune mise à jour Windows depuis le run précédent), ou une DBX qui a rétréci.

---

## Utilisation

```powershell
.\Check-Boot.ps1
```

### Paramètres

| Paramètre | Description |
|---|---|
| `-Silent` | Aucune sortie console, aucune notification, aucune invite — utile pour les tâches planifiées. Les rapports sont générés quand même ; les échecs d'export ou de baseline sont écrits dans le flux d'avertissements. |
| `-SelfTest` | Exécute les 100 assertions internes puis quitte (aucun contrôle système n'est effectué, aucune élévation nécessaire). |
| `-SkipSlowChecks` | Ignore `SFC /verifyonly` et `DISM`, les contrôles les plus lents. Le run est alors *partiel* (voir ci-dessous). |
| `-DeepScan` | Ajoute `DISM /ScanHealth` (lecture seule, lent). Il s'exécute aussi automatiquement quand SFC signale une corruption. |
| `-CreateRestorePoint` | **Ignoré.** Conservé pour que les raccourcis et tâches planifiées existants ne cassent pas : Check-Boot ne modifie rien, un point de restauration ne protégerait donc rien. |
| `-Category <nom(s)>` | N'exécute que la ou les catégories indiquées, en plus du Résumé toujours affiché. Les contrôles lents (signatures des pilotes, SFC/DISM, journaux d'évènements) sont ignorés pour les catégories non demandées. Noms valides : `System`, `Firmware`, `Disk`, `BCD`, `Secure Boot`, `TPM`, `EFI`, `Legacy BIOS`, `Secure Boot Keys`, `Security`, `Boot Drivers`, `Fast Boot`, `BitLocker`, `WinRE`, `Recovery`, `SMART`, `System Integrity`, `Boot Order`, `Dual Boot`, `Hackintosh`, `Win11 Compatibility`, `Boot Log`, `Summary`. |

Un run avec `-Category` ou `-SkipSlowChecks` est **partiel** : sa ligne de score l'indique, et il n'étend pas l'historique des scores (il ne rafraîchit dans la baseline que les valeurs qu'il a réellement mesurées).

### Exemples

```powershell
# Exécution complète
.\Check-Boot.ps1

# Exécution complète avec analyse complète du magasin de composants
.\Check-Boot.ps1 -DeepScan

# Exécution rapide, sans SFC/DISM, sans sortie console
.\Check-Boot.ps1 -Silent -SkipSlowChecks

# Ne vérifier que Secure Boot et le TPM
.\Check-Boot.ps1 -Category "Secure Boot","TPM"

# Ne vérifier que le BCD et les fichiers EFI
.\Check-Boot.ps1 -Category BCD,EFI

# Vérifier la logique interne du script
.\Check-Boot.ps1 -SelfTest
```

---

## Comprendre les résultats et le score

**Score de santé global** (100 → 0) : `-15` par erreur, `-5` par avertissement, `INFO` ne coûte rien, avec deux plafonds :

- tout constat marqué **bloquant** (BCD illisible, Boot Manager ou `winload` absent, aucune ESP, un binaire de démarrage dont la signature ne correspond plus…) plafonne le score à **49** et l'état à CRITIQUE ;
- toute autre **erreur** plafonne le score à **79** : une machine avec une erreur n'est donc jamais EXCELLENTE.

| Score | Etat |
|---|---|
| ≥ 90 | EXCELLENT |
| ≥ 75 | BON |
| ≥ 50 | MOYEN |
| < 50 (ou constat bloquant) | CRITIQUE |

**Score par catégorie** : chaque catégorie part de 100 et est déduite indépendamment (`-30` par erreur, `-10` par avertissement dans cette catégorie), pour qu'une catégorie faible ne se dilue pas dans la moyenne globale. Il n'y a pas de poids par catégorie.

**Une cause, une pénalité.** Un Secure Boot désactivé, par exemple, n'est pénalisé qu'une fois ; les lignes sur les clés et sur la chaîne 2023 rapportent alors des faits sans ajouter de pénalité.

**Les lignes `Not verified`** sont `INFO` et sont comptées dans le résumé. Un nombre élevé signifie que le script n'a pas pu vérifier grand-chose sur cette machine (environnement restreint, cmdlet absente, journal illisible…), pas que la machine est saine.

Les scores de la v6.x reposaient sur un autre modèle et ne sont **pas comparables** ; la tendance repart au deuxième run complet de la v7.

---

## Rapports générés

Chaque exécution écrit des rapports horodatés dans `%USERPROFILE%\Desktop\Maintenance_Reports\Check-Boot\` :

- `Rapport_Boot_<horodatage>.csv`
- `Rapport_Boot_<horodatage>.json`
- `Rapport_Boot_<horodatage>.html` — un tableau de bord en thème sombre avec jauge de score, tendance par rapport à l'exécution précédente, sparkline de l'historique des scores, tuiles par catégorie, section des findings critiques, et un tableau de résultats filtrable. Les compteurs ne comptent que les vrais contrôles (les lignes du Résumé ne sont pas comptées).
- `Baseline_Boot.json` — conservé entre les exécutions pour détecter une dérive (hash de `winload.efi` et des `bootmgfw.efi` de l'ESP et de la copie Windows, taille / SHA256 / nombre d'entrées de la DBX, historique des scores des 20 derniers runs complets). Il est écrit de façon atomique et une copie `Baseline_Boot.json.bak` du dernier fichier valide est conservée ; une baseline corrompue est signalée puis restaurée depuis le `.bak` quand c'est possible. Une baseline écrite par la v6.x est relue sans perte.

Le script n'annonce un fichier de rapport que s'il existe réellement, et liste tout échec d'export.

---

## Limites connues

- **La révocation du PCA 2011** dans la DBX n'est pas contrôlée (l'entrée DBX exacte n'est pas vérifiée) ; la ligne l'indique explicitement.
- **`winre.wim`** n'est pas contrôlé : la partition de récupération est masquée et le script ne monte rien.
- **Les noms de certificats sont informatifs.** Microsoft recommande de décider de la confiance d'après le verdict de Windows plutôt que d'après le nom d'une CA ; le script affiche donc les émetteurs lus mais ne s'appuie que sur `Valid` / `HashMismatch` / `NotSigned`. `Get-AuthenticodeSignature` peut renvoyer le signataire du *catalogue* Windows pour un fichier de démarrage (constaté sous Windows PowerShell 5.1, alors que PowerShell 7 a renvoyé le certificat intégré) ; le certificat *intégré* à `bootmgfw.efi` (celui que vérifie le firmware) est donc affiché sur sa propre ligne, avec la même réponse sur les deux hôtes.
- **Les seuils** d'espace libre de l'ESP (15 / 5 Mo), de nombre d'entrées de chargeur BCD (plus de 6) et d'objets BCD (plus de 40) sont des heuristiques, pas des valeurs Microsoft.
- **Langues :** la reconnaissance de `sfc`/`dism` est validée en anglais et en français ; les formulations allemandes, espagnoles, italiennes et portugaises sont au mieux, avec `CBS.log` en repli. Quand la sortie n'est pas reconnue, la ligne indique `Not verified` au lieu de deviner.
- **L'Event ID 124** (Kernel-Boot) n'est accompagné que d'un indice neutre ; la cause dépend du matériel et du firmware et n'est pas diagnostiquée.
- Si l'ESP ne peut pas être lue sans être montée, les fichiers qu'elle contient sont indiqués `Not verified` ; le script ne la monte jamais.

---

## Pourquoi c'est utile

- Détecte une chaîne de démarrage qui se dégrade silencieusement (un `bootmgfw.efi` modifié sur l'ESP, Secure Boot désactivé ou en Setup Mode, une chaîne de certificats 2023 pas encore déployée, une DBX qui a rétréci, un pilote de démarrage non signé) bien avant que cela ne se traduise par une machine qui ne démarre plus.
- Dit ce qui est *vérifié* et ce qui ne l'est pas, au lieu d'afficher du vert pour des contrôles qui n'ont pas pu s'exécuter.
- Donne aux utilisateurs en dual-boot ou en Hackintosh une visibilité sur la façon dont leur configuration interagit avec la chaîne de démarrage native de Windows, et distingue une vraie installation Linux d'une entrée firmware orpheline laissée par une désinstallation.
- Tolérant à la langue : les détections qui comptent reposent sur des chemins de fichiers littéraux, des GUID et des sources structurées (`ReAgent.xml`, `GetFirmwareType`, identifiants d'évènements) plutôt que sur des messages Windows traduits.
- `-SelfTest` et `-Category` facilitent son intégration dans une suite de maintenance plus large ou dans une tâche planifiée, sans devoir relancer systématiquement l'ensemble des contrôles (plus lent).

---
*Fait partie de la suite de scripts de maintenance/sécurité Windows 11 de Nephren.*
