# Console de treino

Simulador de console de nuvem que roda inteiro no navegador, para praticar conceitos da AWS sem conta, sem custo e sem servidor. A interface é em português, com os termos da AWS em inglês.

Projeto independente de estudo, sem vínculo com a AWS. Nada é criado de verdade.

## Como usar

Abra **https://agaragon.github.io/console-treino/**. Depois da primeira visita, funciona offline.

- **Instalar no Chrome ou Edge:** clique em **Instalar app**, no topo da página.
- **Instalar no iPhone ou iPad:** no Safari, use Compartilhar > Adicionar à Tela de Início.
- **Sem instalar:** baixe `console-treino.html` e abra no navegador.

O progresso fica salvo em cada navegador. Para levar a outro lugar, use **Backup e reinício**.

## O que dá para praticar

- **VPC:** subnets, route tables, internet e NAT gateways, gateway endpoints, security groups e NACLs, com mapa de recursos
- **S3:** versionamento, Block Public Access, bucket policy, lifecycle e site estático
- **EC2 e IAM:** instâncias para testar a rede, roles, usuários e políticas em JSON
- **Testar rede:** segue o pacote salto a salto e mostra onde ele parou
- **Testar IAM:** avalia uma ação e explica qual regra decidiu
- **Laboratórios:** 13 exercícios com correção automática, 3 deles incidentes para diagnosticar
- **Exportar solução:** gera um texto com o desafio, o contexto e a configuração em JSON, para colar em um assistente de IA
- **Terraform e CLI:** código e comandos equivalentes ao que foi montado

## Limites

É uma simulação simplificada: não expõe a API da AWS, então não aceita `terraform apply` nem a AWS CLI. O Terraform gerado teve só a sintaxe conferida (`terraform fmt`). Rode `terraform validate` antes de usar.

## Desenvolvimento

| Arquivo | Papel |
| --- | --- |
| `model.js` | Estado, validações, roteamento, avaliação de políticas, laboratórios e Terraform |
| `app.js` | Interface |
| `index.html` | Página e estilos |
| `manifest.webmanifest`, `sw.js`, `pwa.js`, `icons/` | Instalação como app e uso offline |
| `console-treino.html` | Versão em arquivo único, gerada por `python3 build.py` |

Ao mudar `index.html`, `model.js` ou `app.js`, rode `python3 build.py` para gerar o arquivo único de novo. O GitHub Pages publica a branch `main`. Não há dependências para instalar.
