//
// Copyright (c) 2026 Michael Toth
// Spiralcraft Inc., All Rights Reserved
//
// This package is part of the Spiralcraft project and is licensed under
// a multiple-license framework.
//
// You may not use this file except in compliance with the terms found in the
// SPIRALCRAFT-LICENSE.txt file at the top of this distribution, or available
// at http://www.spiralcraft.org/licensing/SPIRALCRAFT-LICENSE.txt.
//
// Unless otherwise agreed to in writing, this software is distributed on an
// "AS IS" basis, WITHOUT WARRANTY OF ANY KIND, either express or implied.
//
package spiralcraft.acmessl.test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.function.Function;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;

import org.shredzone.acme4j.challenge.TlsAlpn01Challenge;
import org.shredzone.acme4j.toolbox.AcmeUtils;
import org.shredzone.acme4j.toolbox.JSON;
import org.shredzone.acme4j.util.CertificateUtils;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * <p>An ACME certificate authority for the tests, on a free port of the
 *   loopback address. It checks the signature of every request against the
 *   account it names, and a challenge against the certificate the server would
 *   answer with. It can be told to fail at a step.
 * </p>
 *
 * <p>The steps are directory, account, order, authorization, challenge, poll,
 *   finalize and certificate.
 * </p>
 */
class TestCa
  implements AutoCloseable
{
  private static final Base64.Decoder B64=Base64.getUrlDecoder();

  /** What the server answers an acme-tls/1 handshake for a domain with */
  private final Function<String,X509Certificate> responder;

  private final HttpServer server;
  private final KeyPair key=KeyPairUtils.createKeyPair(2048);
  private final X509Certificate root
    =CertificateUtils.createTestRootCertificate
      ("CN=test-ca"
      ,Instant.now().minus(Duration.ofDays(400))
      ,Instant.now().plus(Duration.ofDays(400))
      ,key
      );

  private final HashMap<String,Integer> requests=new HashMap<>();
  private final HashMap<String,Integer> failures=new HashMap<>();
  private final HashMap<String,Account> accounts=new HashMap<>();
  private final ArrayList<Order> orders=new ArrayList<>();
  private int nonce;

  /** How a step fails */
  String problem="serverInternal";
  int problemStatus=500;
  String retryAfter;

  /** Whether orders stay as they are when a challenge is tried */
  boolean stuck;

  /** The Retry-After of an order that is polled */
  String pollRetryAfter;

  /** The validity of the certificates, in days before and after now */
  int daysBefore=0;
  int daysAfter=90;

  private static class Account
  {
    String url;
    String thumbprint;
    PublicKey key;
  }

  private static class Order
  {
    Account account;
    String status="pending";
    List<String> domains=new ArrayList<>();
    List<String> authorizations=new ArrayList<>();
    X509Certificate cert;
  }

  TestCa(Function<String,X509Certificate> responder)
    throws IOException
  {
    this.responder=responder;
    server=HttpServer.create
      (new InetSocketAddress(InetAddress.getLoopbackAddress(),0),0);
    server.createContext("/",this::handle);
    server.start();
  }

  @Override
  public void close()
  { server.stop(0);
  }

  URI directory()
  { return URI.create(url("directory"));
  }

  /**
   * Fail a step a number of times
   */
  synchronized void fail(String step,int times)
  { failures.put(step,times);
  }

  /**
   * How many requests there were for a step
   */
  synchronized int count(String step)
  { return requests.getOrDefault(step,0);
  }

  /**
   * How many requests there were in all
   */
  synchronized int count()
  { return requests.values().stream().mapToInt(i -> i).sum();
  }

  /**
   * How many certificates were issued
   */
  synchronized int issued()
  { return (int) orders.stream().filter(o -> o.cert!=null).count();
  }

  X509Certificate root()
  { return root;
  }

  private String url(String path)
  {
    return "http://127.0.0.1:"+server.getAddress().getPort()+"/"+path;
  }

  private synchronized void handle(HttpExchange x)
    throws IOException
  {
    try
    {
      String[] path=x.getRequestURI().getPath().substring(1).split("/");
      x.getResponseHeaders().add
        ("Replay-Nonce",AcmeUtils.base64UrlEncode(("n"+nonce++).getBytes()));
      if (path[0].equals("nonce"))
      { x.sendResponseHeaders(200,-1);
      }
      else if (fails(path[0]))
      { refuse(x,problemStatus,problem,"made to fail");
      }
      else if (path[0].equals("directory"))
      {
        reply
          (x,200
          ,"{\"newNonce\":\""+url("nonce")+"\",\"newAccount\":\""+url("account")
          +"\",\"newOrder\":\""+url("order")+"\"}"
          );
      }
      else
      { handleSigned(x,path);
      }
    }
    catch (Exception e)
    { refuse(x,500,"serverInternal","test CA: "+e);
    }
    finally
    { x.close();
    }
  }

  private boolean fails(String step)
  {
    requests.merge(step,1,Integer::sum);
    int left=failures.getOrDefault(step,0);
    failures.put(step,Math.max(0,left-1));
    return left>0;
  }

  private void handleSigned(HttpExchange x,String[] path)
    throws Exception
  {
    JSON jws=JSON.parse(x.getRequestBody());
    JSON head=decode(jws.get("protected").asString());

    Account account
      =head.contains("jwk")
      ?account(head.get("jwk").asObject())
      :accounts.get(head.get("kid").asString());
    if (account==null)
    {
      refuse(x,400,"accountDoesNotExist","no such account");
      return;
    }
    Signature signature=Signature.getInstance("SHA256withRSA");
    signature.initVerify(account.key);
    signature.update
      ((jws.get("protected").asString()+"."+jws.get("payload").asString())
        .getBytes(StandardCharsets.US_ASCII)
      );
    if (!signature.verify(B64.decode(jws.get("signature").asString())))
    {
      refuse(x,400,"malformed","the signature is not of the account's key");
      return;
    }

    if (path[0].equals("account"))
    {
      x.getResponseHeaders().add("Location",account.url);
      reply
        (x,accounts.put(account.url,account)==null?201:200
        ,"{\"status\":\"valid\"}"
        );
      return;
    }

    JSON payload
      =jws.get("payload").asString().isEmpty()
      ?null
      :decode(jws.get("payload").asString());
    if (path[0].equals("order"))
    {
      Order order=new Order();
      order.account=account;
      payload.get("identifiers").asArray().stream()
        .forEach(v -> order.domains.add(v.asIdentifier().getDomain()));
      order.domains.forEach(d -> order.authorizations.add("pending"));
      orders.add(order);
      x.getResponseHeaders().add("Location",url("poll/"+(orders.size()-1)));
      reply(x,201,json(order));
      return;
    }

    int id=Integer.parseInt(path[1]);
    Order order=id<orders.size()?orders.get(id):null;
    if (order==null || order.account!=account)
    {
      refuse(x,404,"malformed","No order for ID "+path[1]);
      return;
    }
    switch (path[0])
    {
      case "poll":
        if (pollRetryAfter!=null)
        { x.getResponseHeaders().add("Retry-After",pollRetryAfter);
        }
        reply(x,200,json(order));
        break;
      case "authorization":
        reply(x,200,authorization(order,Integer.parseInt(path[2])));
        break;
      case "challenge":
        validate(order,Integer.parseInt(path[2]));
        reply(x,200,challenge(order,Integer.parseInt(path[2])));
        break;
      case "finalize":
        order.cert
          =issue(order,B64.decode(payload.get("csr").asString()));
        order.status="valid";
        reply(x,200,json(order));
        break;
      case "certificate":
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        for (X509Certificate cert : Arrays.asList(order.cert,root))
        {
          out.write
            (("-----BEGIN CERTIFICATE-----\n"
             +Base64.getMimeEncoder(64,new byte[] {'\n'})
               .encodeToString(cert.getEncoded())
             +"\n-----END CERTIFICATE-----\n"
             ).getBytes(StandardCharsets.US_ASCII)
            );
        }
        reply(x,200,"application/pem-certificate-chain",out.toByteArray());
        break;
      default:
        refuse(x,404,"malformed","no such resource");
    }
  }

  private static JSON decode(String part)
  { return JSON.parse(new String(B64.decode(part),StandardCharsets.UTF_8));
  }

  /**
   * The account of a key, new if the key is not known
   */
  private Account account(JSON jwk)
    throws Exception
  {
    String n=jwk.get("n").asString();
    String e=jwk.get("e").asString();
    String thumbprint
      =AcmeUtils.base64UrlEncode
        (AcmeUtils.sha256hash
          ("{\"e\":\""+e+"\",\"kty\":\"RSA\",\"n\":\""+n+"\"}")
        );
    for (Account known : accounts.values())
    {
      if (known.thumbprint.equals(thumbprint))
      { return known;
      }
    }
    Account account=new Account();
    account.url=url("acct/"+(accounts.size()+1));
    account.thumbprint=thumbprint;
    account.key
      =KeyFactory.getInstance("RSA").generatePublic
        (new RSAPublicKeySpec
          (new BigInteger(1,B64.decode(n)),new BigInteger(1,B64.decode(e)))
        );
    return account;
  }

  /**
   * Try a challenge: the certificate answered with must carry the digest of
   *   the token and the account's thumbprint
   */
  private void validate(Order order,int i)
    throws Exception
  {
    if (stuck)
    { return;
    }
    X509Certificate answer=responder.apply(order.domains.get(i));
    byte[] extension
      =answer!=null
      ?answer.getExtensionValue(TlsAlpn01Challenge.ACME_VALIDATION_OID)
      :null;
    byte[] expected
      =AcmeUtils.sha256hash(token(order,i)+"."+order.account.thumbprint);
    if (extension!=null
        && MessageDigest.isEqual
          (expected
          ,Arrays.copyOfRange(extension,extension.length-32,extension.length)
          )
        )
    {
      order.authorizations.set(i,"valid");
      if (order.authorizations.stream().allMatch("valid"::equals))
      { order.status="ready";
      }
    }
    else
    {
      order.authorizations.set(i,"invalid");
      order.status="invalid";
    }
  }

  private String token(Order order,int i)
  { return "token-"+orders.indexOf(order)+"-"+i;
  }

  private X509Certificate issue(Order order,byte[] csr)
    throws Exception
  {
    JcaX509v3CertificateBuilder builder
      =new JcaX509v3CertificateBuilder
        (new X500Name("CN=test-ca")
        ,BigInteger.valueOf(orders.indexOf(order)+1)
        ,Date.from(Instant.now().minus(Duration.ofDays(daysBefore)))
        ,Date.from(Instant.now().plus(Duration.ofDays(daysAfter)))
        ,new X500Name("CN="+order.domains.get(0))
        ,new JcaPKCS10CertificationRequest(csr).getPublicKey()
        );
    builder.addExtension
      (Extension.subjectAlternativeName
      ,false
      ,new GeneralNames
        (order.domains.stream()
          .map(d -> new GeneralName(GeneralName.dNSName,d))
          .toArray(GeneralName[]::new)
        )
      );
    return new JcaX509CertificateConverter().getCertificate
      (builder.build
        (new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate()))
      );
  }

  private String json(Order order)
  {
    String path="/"+orders.indexOf(order);
    StringBuilder ret=new StringBuilder();
    ret.append("{\"status\":\"").append(order.status)
      .append("\",\"finalize\":\"").append(url("finalize"+path))
      .append("\",\"identifiers\":[");
    for (int i=0;i<order.domains.size();i++)
    { ret.append(i>0?",":"").append(identifier(order,i));
    }
    ret.append("],\"authorizations\":[");
    for (int i=0;i<order.domains.size();i++)
    {
      ret.append(i>0?",":"")
        .append("\"").append(url("authorization"+path+"/"+i)).append("\"");
    }
    ret.append("]");
    if (order.cert!=null)
    {
      ret.append(",\"certificate\":\"").append(url("certificate"+path))
        .append("\"");
    }
    return ret.append("}").toString();
  }

  private String identifier(Order order,int i)
  { return "{\"type\":\"dns\",\"value\":\""+order.domains.get(i)+"\"}";
  }

  private String authorization(Order order,int i)
  {
    return "{\"status\":\""+order.authorizations.get(i)
      +"\",\"identifier\":"+identifier(order,i)
      +",\"challenges\":["+challenge(order,i)+"]}";
  }

  private String challenge(Order order,int i)
  {
    String status=order.authorizations.get(i);
    return "{\"type\":\"tls-alpn-01\",\"status\":\""+status
      +"\",\"url\":\""+url("challenge/"+orders.indexOf(order)+"/"+i)
      +"\",\"token\":\""+token(order,i)+"\""
      +(status.equals("invalid")
       ?",\"error\":{\"type\":\"urn:ietf:params:acme:error:unauthorized\""
         +",\"detail\":\"wrong challenge certificate\"}"
       :""
       )
      +"}";
  }

  private void refuse(HttpExchange x,int status,String type,String detail)
    throws IOException
  {
    if (retryAfter!=null)
    { x.getResponseHeaders().add("Retry-After",retryAfter);
    }
    reply
      (x,status,"application/problem+json"
      ,("{\"type\":\"urn:ietf:params:acme:error:"+type+"\",\"detail\":\""
       +detail.replace('"',' ')+"\"}"
       ).getBytes(StandardCharsets.UTF_8)
      );
  }

  private void reply(HttpExchange x,int status,String json)
    throws IOException
  { reply(x,status,"application/json",json.getBytes(StandardCharsets.UTF_8));
  }

  private void reply(HttpExchange x,int status,String type,byte[] body)
    throws IOException
  {
    x.getResponseHeaders().add("Content-Type",type);
    x.sendResponseHeaders(status,body.length);
    try (OutputStream out=x.getResponseBody())
    { out.write(body);
    }
  }
}
