# Sentinel AV (Android 8+)
## Obtenir l'APK
1. Créer un dépôt GitHub **public**, branche `main`.
2. Settings > Secrets and variables > Actions : créer `KEYSTORE_BASE64` et `KEYSTORE_PASSWORD` (fichier SECRETS_GITHUB.txt).
3. Envoyer tout le contenu de ce dossier, y compris `.github`.
4. Onglet Actions > « APK signé » > télécharger l'artefact, le dézipper, installer l'APK.

## Publier de nouvelles signatures
1. Dans `db/signatures.txt` : augmenter `v=`, ajouter des lignes `sha256|nom`.
2. `sh signer_base.sh /chemin/db_private.pem`
3. Envoyer `signatures.txt` et `signatures.sig` ensemble.

## Test
Créer dans Téléchargements un fichier contenant la chaîne de test officielle EICAR, puis lancer l'analyse.

## Limites
Détection par empreinte exacte des seuls fichiers listés (la base fournie ne contient que le test EICAR).
Pas de protection en temps réel, d'analyse comportementale ni de filtrage web. Ne remplace pas Play Protect.
