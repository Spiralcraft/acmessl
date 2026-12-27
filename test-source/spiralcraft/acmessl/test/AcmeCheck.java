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

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URL;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;

import org.shredzone.acme4j.Identifier;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Problem;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.exception.AcmeLazyLoadingException;
import org.shredzone.acme4j.exception.AcmeRateLimitedException;
import org.shredzone.acme4j.toolbox.JSON;
import org.shredzone.acme4j.util.CertificateUtils;
import org.shredzone.acme4j.util.KeyPairUtils;

import spiralcraft.acmessl.AcmeCertManager;
import spiralcraft.acmessl.AcmeKeyManagerWrapper;
import spiralcraft.acmessl.AcmeProcessState;
import spiralcraft.acmessl.AcmeProcessStatus;
import spiralcraft.log.ContextLog;
import spiralcraft.log.Event;
import spiralcraft.log.GenericLog;
import spiralcraft.log.Level;
import spiralcraft.vfs.Resolver;
import spiralcraft.vfs.Resource;

/**
 * <p>Checks of AcmeCertManager and AcmeKeyManagerWrapper, for
 *   AcmeTest.assy.xml. No check uses the network. Files go in out/.
 * </p>
 */
public class AcmeCheck
{
  private static final String PASSPHRASE="changeit";
  private static final String DOMAIN="a.test";

  /**
   * <p>Whether the key manager answers with the key and certificate of the
   *   second attempt for a domain, and holds no other for it.
   * </p>
   */
  public static boolean retryServesItsOwnChallenge()
    throws Exception
  {
    AcmeCertManager manager=new AcmeCertManager();
    manager.setLogLevel(Level.INFO);
    AcmeKeyManagerWrapper wrapper=new AcmeKeyManagerWrapper(null,manager);

    KeyPair second=null;
    X509Certificate secondCert=null;
    for (int i=0;i<2;i++)
    {
      second=KeyPairUtils.createKeyPair(2048);
      secondCert=selfSigned(second);
      // The provider's answer is parsed for each attempt, so the domain is a
      //   new String each time
      String domain=new String(DOMAIN);
      wrapper.addAcmeEntry(domain,Identifier.dns(domain),second,secondCert);
    }

    String[] aliases=wrapper.getAcmeAliases("RSA");
    return aliases.length==1
      && wrapper.getAcmeAliases("EC").length==0
      && wrapper.getPrivateKey(aliases[0]).equals(second.getPrivate())
      && wrapper.getCertificateChain(aliases[0])[0].equals(secondCert);
  }

  /**
   * <p>What is logged when the provider makes an order for two domains
   *   invalid, followed by the status the manager is left in.
   * </p>
   */
  public static String invalidOrderLog()
    throws Exception
  { return completeInvalidOrder("invalidOrder",false);
  }

  /**
   * <p>The same, when the authorizations cannot be retrieved.
   * </p>
   */
  public static String unreachableReasonsLog()
    throws Exception
  { return completeInvalidOrder("unreachableReasons",true);
  }

  /**
   * <p>What is logged for a request the provider refuses for its rate limit,
   *   wrapped as acme4j wraps an error of a lazy load.
   * </p>
   */
  public static String refusalLog()
    throws Exception
  {
    AcmeRateLimitedException refusal
      =new AcmeRateLimitedException
        (new Problem
          (JSON.parse
            ("{\"type\":\"urn:ietf:params:acme:error:rateLimited\""
            +",\"detail\":\"too many failed authorizations\"}"
            )
          ,url("order/1")
          )
        ,Instant.parse("2026-12-27T08:00:00Z")
        ,null
        );
    AcmeCertManager manager=manager("refusal","https");
    Capture capture=new Capture();
    try
    {
      call
        (manager
        ,"logFailure"
        ,new Class<?>[] {String.class,Exception.class}
        ,"Error initiating cert reorder"
        ,new AcmeLazyLoadingException(Order.class,url("order/1"),refusal)
        );
    }
    finally
    { ContextLog.pop();
    }
    return capture.toString();
  }

  /**
   * <p>Whether a key alias that is not in an existing keystore is added to
   *   it, with the entry already there kept.
   * </p>
   */
  public static boolean keystoreKeepsOtherEntries()
    throws Exception
  {
    KeyPair other=KeyPairUtils.createKeyPair(2048);
    KeyStore ks=KeyStore.getInstance("pkcs12");
    ks.load(null,PASSPHRASE.toCharArray());
    ks.setKeyEntry
      ("other"
      ,other.getPrivate()
      ,PASSPHRASE.toCharArray()
      ,new X509Certificate[] {selfSigned(other)}
      );
    try (OutputStream out=new FileOutputStream("out/keystore.jks"))
    { ks.store(out,PASSPHRASE.toCharArray());
    }

    call(manager("keystore","https"),"ensureDomainKeyPair",new Class<?>[0]);

    KeyStore after=load("out/keystore.jks");
    Key kept=after.getKey("other",PASSPHRASE.toCharArray());
    return after.isKeyEntry("https")
      && kept!=null
      && Arrays.equals(kept.getEncoded(),other.getPrivate().getEncoded());
  }

  /**
   * <p>What is logged, at every level, when an account key is made and when
   *   it is read again.
   * </p>
   */
  public static String accountKeyLog()
    throws Exception
  {
    AcmeCertManager manager=manager("accountKey","https");
    manager.setLogLevel(Level.FINEST);
    manager.setAccountKeystoreResource(resource("accountKey-account.jks"));
    Capture capture=new Capture();
    try
    {
      call(manager,"ensureAccountKeyPair",new Class<?>[0]);
      call(manager,"ensureAccountKeyPair",new Class<?>[0]);
    }
    finally
    { ContextLog.pop();
    }
    return capture.toString();
  }

  /**
   * <p>Whether a manager with no organization makes a CSR and a self-signed
   *   certificate whose subject names none.
   * </p>
   */
  public static boolean organizationIsOptional()
    throws Exception
  {
    AcmeCertManager manager=manager("noOrganization","https");
    byte[] csr
      =(byte[]) call
        (manager
        ,"prepareDomainCSR"
        ,new Class<?>[] {String[].class}
        ,(Object) new String[] {DOMAIN}
        );
    X509Certificate cert
      =(X509Certificate) load("out/noOrganization.jks").getCertificate("https");
    return csr!=null
      && cert.getSubjectX500Principal().getName().equals("CN="+DOMAIN);
  }

  /**
   * Run the renewal's completion on an order the provider made invalid
   */
  private static String completeInvalidOrder
    (String name,boolean unreachable)
    throws Exception
  {
    AcmeCertManager manager=manager(name,"https");
    Login login
      =new Login
        (url("acct/1")
        ,KeyPairUtils.createKeyPair(2048)
        ,new Session(url("directory").toURI())
        );
    set(manager,"order",new InvalidOrder(login,url("order/1"),unreachable));

    AcmeProcessState state=(AcmeProcessState) get(manager,"processState");
    state.setStatus(AcmeProcessStatus.ChallengeTriggered);

    Capture capture=new Capture();
    try
    { call(manager,"completeRenewalProcess",new Class<?>[0]);
    }
    finally
    { ContextLog.pop();
    }
    return capture+"status="+state.getStatus();
  }

  private static AcmeCertManager manager(String name,String alias)
    throws Exception
  {
    AcmeCertManager manager=new AcmeCertManager();
    manager.setDomain(new String[] {DOMAIN});
    manager.setKeystoreInfo(resource(name+".jks"),PASSPHRASE,alias);
    // Set here and not by start(), which also starts the poller
    set(manager,"primaryDomain",DOMAIN);
    set
      (manager
      ,"processState"
      ,AcmeProcessState.resolve(resource(name+"-state.json"))
      );
    return manager;
  }

  private static Resource resource(String name)
    throws Exception
  { return Resolver.getInstance().resolve(new File("out",name).toURI());
  }

  private static KeyStore load(String file)
    throws Exception
  {
    KeyStore ks=KeyStore.getInstance("pkcs12");
    try (InputStream in=new FileInputStream(file))
    { ks.load(in,PASSPHRASE.toCharArray());
    }
    return ks;
  }

  private static X509Certificate selfSigned(KeyPair keyPair)
  {
    return CertificateUtils.createTestRootCertificate
      ("CN="+DOMAIN
      ,Instant.now()
      ,Instant.now().plusSeconds(3600)
      ,keyPair
      );
  }

  static URL url(String path)
    throws Exception
  { return new URL("https://ca.test/"+path);
  }

  private static Object get(AcmeCertManager manager,String name)
    throws Exception
  {
    Field field=AcmeCertManager.class.getDeclaredField(name);
    field.setAccessible(true);
    return field.get(manager);
  }

  private static void set(AcmeCertManager manager,String name,Object value)
    throws Exception
  {
    Field field=AcmeCertManager.class.getDeclaredField(name);
    field.setAccessible(true);
    field.set(manager,value);
  }

  private static Object call
    (AcmeCertManager manager,String name,Class<?>[] types,Object ... args)
    throws Exception
  {
    Method method=AcmeCertManager.class.getDeclaredMethod(name,types);
    method.setAccessible(true);
    return method.invoke(manager,args);
  }

  /**
   * Holds what this thread logs, from its creation to ContextLog.pop()
   */
  private static class Capture
    extends GenericLog
  {
    private final StringBuilder text=new StringBuilder();

    Capture()
    { ContextLog.push(this);
    }

    @Override
    public void log(Event event)
    { text.append(event.getMessage()).append("\n");
    }

    @Override
    public String toString()
    { return text.toString();
    }
  }
}
