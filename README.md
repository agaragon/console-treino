# Console de treino

Simulador de console de nuvem que roda inteiro no navegador, para praticar conceitos da AWS sem conta, sem custo e sem servidor. A interface é em português, com os termos da AWS em inglês.

Projeto independente de estudo, sem vínculo com a AWS. Nada é criado de verdade.

## Como usar

Baixe `console-treino.html` e abra no navegador. Funciona offline, e o progresso fica salvo no próprio navegador.

## O que dá para praticar

- **VPC:** subnets, route tables, internet e NAT gateways, gateway endpoints, security groups e NACLs, com mapa de recursos
- **S3:** versionamento, Block Public Access, bucket policy, lifecycle e site estático
- **EC2 e IAM:** instâncias para testar a rede, roles, usuários e políticas em JSON
- **Testar rede:** segue o pacote salto a salto e mostra onde ele parou
- **Testar IAM:** avalia uma ação e explica qual regra decidiu
- **Laboratórios:** 13 exercícios com correção automática, 3 deles incidentes para diagnosticar
- **Terraform e CLI:** código e comandos equivalentes ao que foi montado

## Limites

É uma simulação simplificada: não expõe a API da AWS, então não aceita `terraform apply` nem a AWS CLI. O Terraform gerado teve só a sintaxe conferida (`terraform fmt`). Rode `terraform validate` antes de usar.

## Desenvolvimento

| Arquivo | Papel |
| --- | --- |
| `model.js` | Estado, validações, roteamento, avaliação de políticas, laboratórios e Terraform |
| `app.js` | Interface |
| `index.html` | Página e estilos |
| `console-treino.html` | Versão em arquivo único, gerada por `python3 build.py` |

Edite os três primeiros e gere o último de novo. Não há dependências para instalar.
