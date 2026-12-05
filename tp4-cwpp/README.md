# TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique

**Cours :** 420-E05-UC – Veille technologique en cybersécurité · Évaluation 4
**Nom :** Bouchaib Fakir
**Date des manipulations :** 4 décembre 2026 · **Environnement :** Microsoft Azure (abonnement « Azure subscription 1 »)

> **Usage de l'IA :** j'ai utilisé un assistant d'IA pour comprendre les alertes, vérifier des sources et améliorer mon texte. Les manipulations dans Azure et les captures sont les miennes, et je peux expliquer chaque partie de ce travail.

---

## Partie A – Mettre en place la protection

Ressources créées : groupe `rg-cwpp-bf` (Canada Central), budget mensuel de 2 $ avec alerte à 50 %, compte de stockage `cwppbf01` (Standard, LRS) et conteneur privé `depot-fournisseurs`.

### Q1. Paramètres de Defender for Storage

Defender for Storage est activé sur le compte `cwppbf01` **seulement** (« Activé sur un compte de stockage »), sans remplacer les paramètres de l'abonnement. L'analyse des programmes malveillants lors du chargement est activée, et les résultats sont stockés en balises d'index de blob. La détection des menaces de données sensibles est désactivée.

La limite mensuelle d'analyse est réglée à **10 Go**, le minimum que le portail accepte : la valeur de 1 Go demandée dans l'énoncé est refusée avec le message « La valeur doit être un entier 32 bits, 10 Go ou plus ». J'ai aussi dû enregistrer le fournisseur de ressources `Microsoft.EventGrid` dans l'abonnement : sans cela, l'activation de l'analyse des maliciels échouait (activation « partiellement réussie »).

![Paramètres Defender for Storage : analyse des maliciels activée, limite à 10 Go](captures/q1-parametres-defender-10go.png)

![Page principale : activé sur un compte de stockage, analyse des maliciels cochée](captures/q1-etendue-compte-seul.png)

![Centre de stockage : seul cwppbf01 est protégé, fakir01 et statique restent non protégés](captures/q1-centre-de-stockage.png)

### Q2. Pourquoi une seule ressource? Et dans une vraie PME?

Dans ce TP, activer la protection sur une seule ressource limite les coûts : le service est payant (10 $ par compte de stockage par mois, plus 0,15 $ par Go analysé), et une activation au niveau de l'abonnement aurait protégé et facturé tous les comptes de stockage, y compris ceux qui ne font pas partie du TP (`statique` et `fakir01`). Le Centre de stockage confirme que seul `cwppbf01` était protégé. Cela permet aussi d'isoler l'expérimentation.

Dans une vraie PME, j'activerais plutôt la protection au niveau de l'abonnement : les comptes existants et les futurs sont protégés automatiquement, ce qui évite qu'un compte créé plus tard reste sans protection. Je commencerais par le compte le plus exposé (celui où les fournisseurs déposent des fichiers), puis j'étendrais à l'abonnement après avoir estimé le coût selon le nombre de comptes et le volume de fichiers.

---

## Partie B – Simuler une menace et détecter l'alerte

Fichiers déposés avec Cloud Shell (session éphémère) dans `depot-fournisseurs` : `facture-fournisseur.txt` (fichier de test EICAR) et `facture-saine.txt`.

### Q3. Résultat de l'analyse

| Fichier | Malware Scanning scan result | Heure d'analyse (UTC) |
|---|---|---|
| `facture-fournisseur.txt` (EICAR) | **Malicious** | 2026-12-05 01:09:18Z |
| `facture-saine.txt` | **No threats found** | 2026-12-05 01:09:43Z |

Defender a distingué le fichier infecté du fichier sain automatiquement, en quelques secondes et sans intervention de ma part.

![Balises d'index du fichier EICAR : Malicious](captures/q3-balises-eicar-malicious.png)

![Balises d'index du fichier sain : No threats found](captures/q3-balises-fichier-sain.png)

### Q4. Alerte de sécurité

| Élément | Réponse |
|---|---|
| Titre de l'alerte | Malicious blob uploaded to storage account |
| Gravité | Élevée |
| Ressource touchée | `cwppbf01` (compte de stockage), dans Azure subscription 1 |
| Heure de détection | 04/12/2026, 20 h 09 (analyse à 01:09:18Z, soit 20 h 09 min 18 s à Montréal) |
| Tactique MITRE ATT&CK indiquée | Mouvement latéral (Lateral Movement) |
| Actions recommandées par Defender | Inspecter les journaux de la ressource autour de l'heure de l'alerte. Isoler le blob infecté (le déplacer ou le supprimer) et envisager une réponse automatisée. S'il s'agit d'un faux positif, soumettre le blob pour analyse. Vérifier si d'autres utilisateurs ou applications ont accédé au blob, retracer l'origine du téléversement, bloquer l'entité compromise et envisager de changer les clés du compte. Résoudre les recommandations de sécurité pour réduire la surface d'attaque. |

Type de maliciel détecté : `Virus:DOS/EICAR_Test_File`. Détecté par Microsoft.

![Alerte : détails](captures/q4-alerte-details.png)

![Alerte : tactique MITRE ATT&CK (Mouvement latéral)](captures/q4-alerte-tactique-mitre.png)

![Alerte : onglet Agir (actions recommandées)](captures/q4-alerte-agir.png)

### Q5. Délai entre le téléversement et l'alerte

Le fichier EICAR a été téléversé à 20 h 09 min 16 s (balise « Blob upload time » : 01:09:16Z) et analysé à 01:09:18Z, soit **environ 2 secondes** plus tard. L'alerte est horodatée 20 h 09, dans la même minute.

Pour une PME de 25 employés avec un seul technicien, ce délai est largement acceptable : la détection est automatique et quasi immédiate, et elle précède tout téléchargement du fichier par un employé. Ce qui compte surtout, c'est que quelqu'un voie l'alerte à temps, par exemple grâce à une notification par courriel.

![Heure de création du fichier EICAR : 20 h 09 min 16 s](captures/q5-heure-televersement-eicar.png)

### Q6. Réagir : deux autres actions dans une vraie entreprise

J'ai supprimé `facture-fournisseur.txt` du conteneur et changé l'état de l'alerte à **Résolu**.

![Confirmation de suppression du fichier EICAR](captures/q6-suppression-fichier-eicar.png)

![Alerte au statut Résolu](captures/q6-alerte-resolue.png)

Dans une vraie entreprise, je ferais aussi :

1. **Contacter le fournisseur** : l'informer que son poste a probablement déposé un fichier infecté, lui demander de le faire analyser et nettoyer, et vérifier quels autres fichiers il a envoyés. Je révoquerais temporairement l'accès qu'il utilise (clé, jeton d'accès partagé).
2. **Automatiser la réponse** : configurer une réponse automatique (par exemple, supprimer ou mettre en quarantaine les blobs malveillants) et activer les notifications par courriel, pour que le technicien soit prévenu sans consulter le portail.

---

## Partie C – Faire la veille

### Q7. Technique MITRE ATT&CK

La technique retenue est **Taint Shared Content (T1080)**, de la tactique Mouvement latéral. Un attaquant ajoute du contenu malveillant dans un espace de stockage partagé (lecteur réseau, dépôt de code interne) ; quand un utilisateur ouvre ce contenu, le code malveillant s'exécute sur un autre système, ce qui permet à l'attaquant de se déplacer.

Elle correspond au scénario : le fournisseur dépose un fichier infecté dans le conteneur partagé de la PME, et un employé qui l'ouvrirait pourrait propager l'infection. Defender a d'ailleurs classé l'alerte dans cette tactique.

![Recherche de T1080 sur attack.mitre.org](captures/q7-recherche-mitre-t1080.png)

### Q8. Une menace réelle

L'alerte AL26-010 du Centre canadien pour la cybersécurité (1er mai 2026) décrit des cybercriminels qui, depuis la mi-2025, compromettent des environnements SaaS d'entreprise par ingénierie sociale (hameçonnage vocal, faux portails d'authentification, abus du soutien technique) plutôt que par une faille logicielle. Les organisations qui utilisent des services infonuagiques et des fournisseurs d'identité sont visées : les attaquants volent des données avec des API légitimes, puis font de l'extorsion, souvent sans déployer de maliciel. Defender for Storage n'aurait probablement pas aidé, car il détecte des fichiers malveillants téléversés, alors qu'ici l'attaquant se sert d'identifiants valides sans fichier infecté; son analyse de l'activité pourrait au mieux signaler des accès inhabituels sur un compte de stockage touché.

**Source :** Centre canadien pour la cybersécurité, *Alerte AL26-010 – Compromission d'environnements SaaS d'entreprise par des cybercriminels se livrant à des activités d'ingénierie sociale*, 1er mai 2026. https://cyber.gc.ca/en/alerts-advisories/al26-010-cyber-criminals-social-engineering-enabled-compromise-enterprise-saas-environments (consultée le 4 décembre 2026).

### Q9. Une limite de la détection par signature ou réputation

Une détection basée sur la signature ou la réputation d'un fichier ne reconnaît que ce qui est **déjà connu**. Mon essai utilisait le fichier EICAR, que tous les antivirus reconnaissent volontairement : c'était le cas le plus facile. Un maliciel nouveau ou modifié (par exemple recompilé, obfusqué ou chiffré) a une autre empreinte, par exemple un autre hachage, et peut passer sans alerte tant que sa signature n'est pas connue. Cette détection doit donc être complétée par d'autres contrôles (limiter les droits d'écriture, surveiller le comportement, former les utilisateurs).

---

## Partie D – Comparer et recommander

### Q10. Tableau comparatif : Defender for Storage et ClamAV

| Critère | Defender for Storage | ClamAV (solution libre) |
|---|---|---|
| Ce qui est protégé | Les comptes de stockage Azure (blobs). Activation compte par compte ou pour tout l'abonnement. | Fichiers analysés avec ClamScan (à la demande) ou le démon ClamD ; outil conçu surtout pour le courriel sur des passerelles. Protection en temps réel sous Linux seulement (ClamOnAcc). Aucun lien avec un stockage Azure n'est décrit dans la documentation consultée. |
| Fonctions de détection | Analyse des maliciels au chargement avec résultat en balises d'index de blob (Malicious ou No threats found) ; alerte de sécurité avec tactique MITRE ; analyse de l'activité ; détection de données sensibles (en option). | Détection par signatures (hachages, contenu, règles YARA, hameçonnage), bases fournies par Cisco. Aucune alerte avec tactique MITRE n'a été trouvée dans la documentation consultée. |
| Coût (licence et exploitation) | 10 $ par compte de stockage par mois, plus 0,15 $ par Go analysé. Plafond d'analyse minimum accepté : 10 Go. | Licence gratuite (GPLv2). Coût d'exploitation : un serveur à héberger (3 Gio de RAM ou plus recommandés sous Linux) et le temps du technicien. |
| Effort d'installation et d'entretien | Activation en quelques clics ; il a fallu enregistrer le fournisseur `Microsoft.EventGrid`. Service et signatures gérés par Microsoft. | Installation par paquets, Docker ou compilation ; configuration ; mises à jour des signatures avec Freshclam ; supervision du service à la charge du technicien. |
| Intégration avec Azure | Native : alertes dans Defender pour le cloud, Event Grid, résultats possibles dans Log Analytics. | Non décrite dans la documentation consultée ; à construire (hypothèse à valider). |
| Compétences requises dans l'équipe | Administration Azure de base ; peu de compétences en sécurité pour lire l'alerte. | Administration Linux, ligne de commande, configuration de services (déduction à partir des étapes d'installation). |

**Sources :** pour Defender for Storage, mon essai et le portail Azure (Defender pour le cloud), 4 décembre 2026 ; pour ClamAV, la documentation officielle (voir la liste des sources).

### Q11. Recommandation à la direction

> À la direction,
>
> Je recommande d'activer Defender for Storage d'abord sur le compte où les fournisseurs déposent leurs fichiers, puis, selon le budget, au niveau de l'abonnement pour couvrir les futurs comptes. Je ne recommande pas de solution libre pour l'instant.
>
> Lors de mon essai, le fichier de test infecté a été étiqueté « Malicious » environ deux secondes après son dépôt, et une alerte de gravité élevée est apparue sans aucune intervention. L'activation a pris quelques clics, et Microsoft assure le service et les mises à jour.
>
> Cette simplicité compte pour une PME de 25 employés avec un seul technicien. ClamAV est gratuit, mais il demande un serveur à héberger, des signatures à mettre à jour et une intégration avec Azure que la documentation consultée ne décrit pas. Ce temps coûterait probablement plus cher que les 10 $ par compte et par mois de Defender, plus 0,15 $ par Go analysé, pour des dépôts hebdomadaires de petits fichiers. Il faudra aussi configurer une notification par courriel, sinon personne ne verra l'alerte.
>
> Limite : Defender for Storage ne protège que les comptes de stockage Azure, pas les postes ni les serveurs, et il repose sur des signatures, donc un maliciel nouveau peut passer. Un antivirus de poste pourrait compléter la protection.

---

## Nettoyage

Le groupe de ressources `rg-cwpp-bf` a été supprimé (compte de stockage et rubrique système Event Grid inclus), puis j'ai vérifié qu'aucun plan payant n'est activé au niveau de l'abonnement : seul le CSPM Fondamental (gratuit) est actif.

### Q12. Preuve de la suppression

![Notification : groupe de ressources rg-cwpp-bf supprimé](captures/q12-groupe-supprime-notification.png)

![Plans Defender de l'abonnement : CSPM](captures/nettoyage-plans-defender-cspm.png)

![Plans Defender de l'abonnement : CWPP, tous désactivés](captures/nettoyage-plans-defender-cwpp.png)

---

## Sources (date de consultation : 4 décembre 2026)

- Portail Azure, Microsoft Defender pour le cloud (mon essai) : portal.azure.com
- MITRE ATT&CK, *Taint Shared Content (T1080)* : https://attack.mitre.org/techniques/T1080/
- Centre canadien pour la cybersécurité, *Alerte AL26-010* (1er mai 2026) : https://cyber.gc.ca/en/alerts-advisories/al26-010-cyber-criminals-social-engineering-enabled-compromise-enterprise-saas-environments
- ClamAV, documentation officielle : https://docs.clamav.net/
- ClamAV, table des matières de la documentation : https://docs.clamav.net/toc.html
- ClamAV, notes de version (NEWS) : https://github.com/Cisco-Talos/clamav/blob/main/NEWS.md
