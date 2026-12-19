# Cópias de segurança do Ferreira Control

Rotina automática (GitHub Actions) que copia toda a base de dados Firestore do Ferreira Control.

- Todos os dias a partir das 05:00 (Lisboa); verificação de hora a hora para pedidos feitos na app ("Fazer cópia agora", "Repor") e novas tentativas.
- As cópias ficam cifradas (AES-256-GCM) nas *Releases* deste repositório privado.
- Retenção: 30 diárias, 12 semanais, 12 mensais (+ 30 manuais e 30 "Antes de repor").
- Se uma execução falhar, o GitHub envia um email ao dono do repositório e a app mostra um alerta.
- Repor também pode ser feito aqui: Actions > Cópias de segurança > Run workflow, modo `restore`, com o id da cópia.

O acesso ao Firebase é feito sem chaves (Workload Identity Federation: o Google só confia neste repositório). Segredo necessário (Settings > Secrets and variables > Actions): `BACKUP_PASSPHRASE`, uma senha com pelo menos 16 caracteres.
Não apague nem altere a senha `BACKUP_PASSPHRASE`: sem ela as cópias não podem ser abertas.

