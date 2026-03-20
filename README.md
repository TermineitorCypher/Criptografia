# Criptografia Robusta em Java

Este projeto implementa criptografia forte baseada em:

- AES-256 em modo GCM (confidencialidade + integridade/autenticacao)
- KDF com PBKDF2-HMAC-SHA256 e alto custo computacional
- Salt e IV aleatorios por mensagem
- Payload versionado para evolucao segura

## Requisitos

- Java 17+
- Maven 3.8+

## Executar exemplo

```bash
mvn -q compile exec:java -Dexec.mainClass="br.com.seguranca.CriptografiaRobusta"
```

Se seu Maven nao tiver o plugin de exec configurado, rode:

```bash
mvn -q compile
java -cp target/classes br.com.seguranca.CriptografiaRobusta
```

## Como usar no codigo

```java
char[] senha = "SenhaMuitoForte_E_Unica".toCharArray();
String cifrado = CriptografiaRobusta.criptografarParaBase64("segredo", senha);
String texto = CriptografiaRobusta.descriptografarDeBase64(cifrado, senha);
```

## Boas praticas importantes

- Use senha longa e unica (idealmente 16+ caracteres aleatorios)
- Nao reutilize senhas entre sistemas
- Se puder, prefira chave aleatoria gerenciada em cofre de segredos (KMS/HSM)
- Guarde logs sem expor texto plano nem payloads sensiveis
