<div align="center">

# Home Lab SOC

**Lab de détection et de triage SOC avec Wazuh, Suricata et Zeek**

[![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-005571?logo=wazuh&logoColor=white)](https://wazuh.com/)
[![Suricata](https://img.shields.io/badge/Suricata-IDS%2FIPS-EF3B2D?logo=suricata&logoColor=white)](https://suricata.io/)
[![Zeek](https://img.shields.io/badge/Zeek-NSM-777BB4?logo=zeek&logoColor=white)](https://zeek.org/)
[![Kali Linux](https://img.shields.io/badge/Kali_Linux-Testing-557C94?logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-Server_%2B_Desktop-E95420?logo=ubuntu&logoColor=white)](https://ubuntu.com/)
[![MITRE ATT%26CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-000000?logo=mitre&logoColor=white)](https://attack.mitre.org/)

*Portfolio technique — collecte de télémétrie, détection réseau et investigation d’alertes dans un environnement isolé.*

</div>

---

## Sommaire

- [Vue d’ensemble](#vue-densemble)
- [Architecture du lab](#architecture-du-lab)
- [Scénarios documentés](#scénarios-documentés)
  - [01 — Brute force SSH](#01--brute-force-ssh)
  - [02 — Reconnaissance Nmap](#02--reconnaissance-nmap)
  - [03 — Attaques web sur DVWA](#03--attaques-web-sur-dvwa)
- [Règles de détection personnalisées](#règles-de-détection-personnalisées)
- [Leçons apprises et difficultés](#leçons-apprises-et-difficultés)
- [Stack technique](#stack-technique)
- [Travaux futurs](#travaux-futurs)
- [Contact](#contact)

## Vue d’ensemble

Ce dépôt documente un home lab SOC de trois machines conçu pour suivre une activité offensive contrôlée depuis la génération de l’événement jusqu’à sa visibilité dans les outils de sécurité. Il met en pratique la collecte de journaux hôte avec **Wazuh**, l’inspection réseau avec **Suricata** et l’analyse de métadonnées de trafic avec **Zeek**.

Les scénarios et captures constituent un portfolio orienté analyste SOC : génération d’IOC, validation de télémétrie, qualification des alertes et identification des angles morts. Les essais sont prévus pour le réseau de laboratoire autorisé uniquement.

> **État de ce checkout :** les captures se trouvent dans `evidence/screenshots/` (16 fichiers). Les répertoires `screenshots/01-ssh-bruteforce/`, `screenshots/02-nmap-recon/`, `screenshots/03-webapp-attack/` ainsi que `rules/wazuh-local-rules.xml` et `rules/suricata-local.rules` ne sont pas présents dans la copie examinée. Les blocs de règles ci-dessous sont donc des exemples de référence à valider, pas une copie garantie des règles déployées.

## Architecture du lab

```mermaid
flowchart LR
    K["Kali Linux<br/>Génération des scénarios"]
    D["Ubuntu Desktop<br/>Cible + DVWA<br/>Agent Wazuh"]
    S["Ubuntu Server<br/>Wazuh Manager + Dashboard<br/>Suricata + Zeek"]

    K -->|SSH / Hydra| D
    K -->|SYN scan / Nmap| D
    K -->|HTTP / SQLMap| D
    D -->|journaux hôte et FIM| S
    K -.->|trafic observé sur le segment du lab| S
    D -.->|trafic observé sur le segment du lab| S
    S -->|alertes, événements et journaux| S
```

Wazuh collecte les événements de l’agent installé sur la cible. Suricata inspecte le trafic réseau visible depuis son interface de capture et produit des alertes IDS; Zeek fournit des journaux de connexions et de protocoles utiles à la chronologie. La visibilité passive dépend du mode réseau VirtualBox et du placement de l’interface de capture : le trafic unicast entre deux VMs n’est pas automatiquement visible par une troisième VM.

## Scénarios documentés

### 01 — Brute force SSH

**MITRE ATT&CK :** [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

**Objectif.** Générer des échecs d’authentification SSH contrôlés depuis Kali et vérifier leur corrélation dans Wazuh et les journaux d’authentification de la cible.

**Commandes clés** (remplacer les variables par les valeurs du réseau isolé du lab) :

```bash
# Kali — tentative contrôlée contre le service SSH de la cible
hydra -l <utilisateur_lab> -P <wordlist_de_test> ssh://<IP_UBUNTU_DESKTOP> -t 4

# Ubuntu Desktop — contexte des événements SSH
sudo journalctl -u ssh --since "15 minutes ago"
sudo tail -n 100 /var/log/auth.log
```

**Éléments de preuve** — baseline → génération → alerte → corrélation → mesure de mitigation :

![État de référence Wazuh](evidence/screenshots/01-ssh-bruteforce_01-baseline-wazuh.png)
![Tentatives SSH depuis Kali avec Hydra](evidence/screenshots/01-ssh-bruteforce_02-attack-kali-hydra.png)
![Alerte Wazuh sur les échecs SSH](evidence/screenshots/01-ssh-bruteforce_03-detection-wazuh-alert.png)
![Corrélation avec les journaux d’authentification](evidence/screenshots/01-ssh-bruteforce_04-correlation-authlog.png)
![Règle pare-feu iptables — élément bonus](evidence/screenshots/01-ssh-bruteforce_05-bonus-iptables.png)

**Analyse de détection.** Wazuh met en évidence les échecs SSH remontés par l’agent et permet de rapprocher l’alerte des événements de `/var/log/auth.log`. La capture pare-feu illustre une piste de mitigation; elle ne suffit pas à établir qu’un blocage automatique est configuré.

**Detection gaps.** Des échecs isolés peuvent être du bruit légitime; le seuil de corrélation doit être testé avec le débit et la fenêtre temporelle choisis. Vérifier la couverture des journaux, la synchronisation horaire, les faux positifs et le comportement après redémarrage. Aucun indicateur Suricata/Zeek dédié à ce scénario n’est démontré par les captures présentes.

### 02 — Reconnaissance Nmap

**MITRE ATT&CK :** [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/)

**Objectif.** Énumérer les ports exposés sur la cible et comparer l’alerte Suricata à la télémétrie de connexion Zeek.

**Commandes clés :**

```bash
# Kali — SYN scan sur la cible du lab
sudo nmap -sS -T3 -p- <IP_UBUNTU_DESKTOP>

# Ubuntu Server — journaux produits par les capteurs (chemins selon installation)
sudo tail -f /var/log/suricata/fast.log
sudo tail -f /opt/zeek/logs/current/conn.log
```

**Éléments de preuve** — scan → signal Suricata → contexte Zeek :

![État de référence Suricata et Zeek](evidence/screenshots/02-nmap-recon_01-baseline-suricata-zeek.png)
![SYN scan Nmap depuis Kali](evidence/screenshots/02-nmap-recon_02-attack-kali-synscan.png)
![Alerte Suricata sur la règle personnalisée](evidence/screenshots/02-nmap-recon_03-detection-suricata-custom-rule.png)
![Connexions observées dans Zeek](evidence/screenshots/02-nmap-recon_04-detection-zeek-connlog.png)

**Analyse de détection.** La règle Suricata personnalisée signale une activité de scan selon ses critères; `conn.log` de Zeek permet d’examiner les connexions, ports et états observés. La corrélation temporelle entre l’adresse source, la cible et les ports sondés est essentielle.

**Detection gaps.** Un seuil fixe peut manquer un scan lent ou déclencher sur une activité d’inventaire autorisée. Une interface en mode NAT ou vSwitch ne recevant pas le trafic unicast peut empêcher les capteurs de voir le scan. Un `conn.log` seul apporte de la télémétrie, pas nécessairement une détection qualifiée.

### 03 — Attaques web sur DVWA

**MITRE ATT&CK :** [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) pour l’exploitation web; [T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/) pour le dépôt de web shell.

**Objectif.** Évaluer la visibilité de requêtes SQLi simulées et d’un téléversement de fichier dans DVWA, puis confronter la télémétrie Zeek, les signatures Suricata et les alertes FIM Wazuh.

**Commandes clés** (DVWA est volontairement vulnérable; utiliser uniquement l’instance isolée) :

```bash
# Kali — découverte de la cible web
nmap -sV -p 80,443 <IP_UBUNTU_DESKTOP>

# SQLMap — exemple de test sur le formulaire DVWA; adapter cookie et paramètre
sqlmap -u "http://<IP_UBUNTU_DESKTOP>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie="PHPSESSID=<SESSION>; security=low" -p id --dbs

# Compléter l’investigation dans les journaux (emplacements dépendants du déploiement)
sudo tail -f /var/log/apache2/access.log
sudo tail -f /var/log/suricata/fast.log
```

**Éléments de preuve** — application prête → énumération SQLi → télémétrie et lacune signature → upload → FIM :

![DVWA en place](evidence/screenshots/03-webapp-attack_00-dvwa-setup.png)
![Découverte de répertoires avec Gobuster](evidence/screenshots/03-webapp-attack_02-attack-kali-gobuster.png)
![SQLMap — bases détectées](evidence/screenshots/03-webapp-attack_03-attack-kali-sqlmap-dbs.png)
![SQLMap — tables énumérées](evidence/screenshots/03-webapp-attack_04-attack-kali-sqlmap-tables.png)
![SQLMap — dump et mots de passe testés](evidence/screenshots/03-webapp-attack_05-attack-kali-sqlmap-dump-cracked.png)
![Événement HTTP SQLi marqué dans Zeek](evidence/screenshots/03-webapp-attack_06-detection-zeek-http-sqli-tag.png)
![Lacune de signature SQLi Suricata observée](evidence/screenshots/03-webapp-attack_07-suricata-no-sqli-signature-gap.png)
![Téléversement de web shell réussi dans DVWA](evidence/screenshots/03-webapp-attack_08-upload-webshell-success.png)
![Alerte FIM Wazuh sur le fichier téléversé](evidence/screenshots/03-webapp-attack_09-detection-wazuh-fim-shell-upload.png)

**Analyse de détection.** Zeek apporte une trace HTTP exploitable et un tag SQLi visible dans la capture. La preuve Suricata documente l’absence de signature SQLi déclenchée dans cette configuration. Après téléversement, Wazuh FIM signale une modification de fichier côté hôte, ce qui complète la télémétrie réseau par une observation de l’impact sur disque.

**Detection gaps.** Une requête HTTP non chiffrée est plus simple à inspecter qu’une session TLS; le chiffrement, l’encodage et les variantes d’attaque influent sur la détection. La couverture Suricata dépend des règles chargées et de leur actualisation. FIM détecte un changement dans un chemin surveillé mais ne qualifie pas, à lui seul, le contenu ou l’intention du fichier. Les captures ne démontrent pas de prévention automatique.

## Règles de détection personnalisées

Les règles annoncées sont **Wazuh `100100`** pour les échecs SSH répétés et **Suricata `9000001`** pour le scan de ports. Le dépôt local consulté ne contient pas les fichiers de règles; les exemples ci-dessous illustrent une implémentation plausible et doivent être comparés aux règles réellement déployées avant usage.

### Wazuh — règle locale `100100`

Exemple de corrélation de plusieurs événements correspondant à la règle Wazuh `5716` (échec d’authentification SSH dans certaines versions/configurations). Vérifier l’ID parent dans les alertes de votre installation :

```xml
<group name="local,ssh,authentication,">
  <rule id="100100" level="10" frequency="5" timeframe="120">
    <if_matched_sid>5716</if_matched_sid>
    <description>Multiple SSH authentication failures in a short time window</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>
```

La règle agrège les événements correspondants dans une fenêtre de 120 secondes et élève la sévérité après cinq occurrences. Valider le comportement de fréquence, les champs décodés, les éventuelles exceptions et la syntaxe avec la version Wazuh utilisée.

### Suricata — règle locale `9000001`

Exemple d’alerte sur un volume de paquets SYN vers le réseau protégé. Adapter `HOME_NET`, le seuil et le flux de capture à la topologie réelle :

```suricata
alert tcp any any -> $HOME_NET any (msg:"LOCAL TCP SYN scan threshold exceeded"; flags:S; flow:stateless; detection_filter:track by_src, count 20, seconds 5; classtype:attempted-recon; sid:9000001; rev:1;)
```

Ce seuil est un indicateur de reconnaissance, pas une preuve d’intention malveillante. Tester aussi les scans lents, les clients légitimes bavards et la visibilité effective du trafic avant de traiter l’alerte comme IOC fiable.

## Leçons apprises et difficultés

- **Compatibilité DVWA/PHP :** PHP 8.5 a exposé des incompatibilités liées aux exceptions `mysqli` dans l’installation testée. Vérifier la compatibilité de la version DVWA, de PHP et de la configuration avant d’attribuer un échec à la détection.
- **Persistance Zeek :** le service Zeek n’a pas survécu à certains redémarrages de VM. Le démarrage automatique, les dépendances réseau et l’état du service doivent être contrôlés après reboot; une capture antérieure ne prouve pas la disponibilité continue.
- **Règles Suricata :** une installation sans ruleset externe (ET) peut ne pas détecter les signatures applicatives attendues. Confirmer les sources activées, les règles chargées et les compteurs avant chaque scénario.
- **Sessions PHP :** les sessions DVWA expirent et les tests SQLMap peuvent alors retourner une page de connexion ou des réponses non pertinentes. Revalider le cookie et le niveau de sécurité immédiatement avant le test.
- **Observabilité réseau :** la collecte dépend du mode de carte virtuelle et du trafic réellement visible sur l’interface de capture; configurer un port miroir ou un mode adapté si nécessaire.
- **Qualité des preuves :** conserver horodatages, adresses et versions avec chaque exécution facilite la corrélation entre journaux hôte, Suricata, Zeek et Wazuh.

## Stack technique

| Composant | Rôle dans le lab |
|---|---|
| [Wazuh](https://wazuh.com/) | SIEM/XDR, agent hôte, alertes et FIM |
| [Suricata](https://suricata.io/) | IDS/IPS réseau et règles personnalisées |
| [Zeek](https://zeek.org/) | Network Security Monitoring et journaux de protocoles |
| [DVWA](https://github.com/digininja/DVWA) | Application web volontairement vulnérable de laboratoire |
| [Kali Linux](https://www.kali.org/) | Machine de simulation offensive contrôlée |
| [Ubuntu](https://ubuntu.com/) | Hôte capteur/manager et cible desktop |
| [VirtualBox](https://www.virtualbox.org/) | Virtualisation des trois machines |
| [MITRE ATT&CK](https://attack.mitre.org/) | Référentiel de tactiques et techniques adverses |

## Travaux futurs

1. **Scénario 4 — Privilege escalation :** simuler une élévation de privilèges contrôlée et corréler `sudo`, événements système et changements FIM.
2. **Scénario 5 — Lateral movement SMB :** observer une activité SMB entre hôtes du lab et documenter les événements réseau/hôte pertinents.
3. **Scénario 6 — C2 simulation :** générer un beaconing inoffensif et contrôlé pour évaluer périodicité, DNS et connexions sortantes.
4. **Scénario 7 — DNS tunneling :** tester une simulation bénigne de requêtes DNS anormales et les limites de détection côté Zeek/Suricata.
5. Ajouter les fichiers de configuration et règles réellement utilisés, avec versions, étapes de validation et résultats attendus.

## Contact

**Khalil Laknifli** · [GitHub](https://github.com/KvalixX) · [LinkedIn](https://www.linkedin.com/in/)

> Le lien LinkedIn est à remplacer par l’URL du profil souhaité.

