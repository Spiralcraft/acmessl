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
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Date;

import javax.net.ssl.KeyManagerFactory;

import spiralcraft.acmessl.AcmeCertManager;
import spiralcraft.acmessl.AcmeKeyManagerWrapper;
import spiralcraft.acmessl.AcmeProcessState;
import spiralcraft.acmessl.AcmeProcessStatus;
import spiralcraft.vfs.Resolver;
import spiralcraft.vfs.Resource;
import spiralcraft.vfs.ovl.OverlayResource;
import spiralcraft.vfs.util.ResourceWrapper;

/**
 * <p>Checks of the renewal cycle of AcmeCertManager against TestCa, for
 *   RenewalTest.assy.xml. Each check runs in its own directory in out/, and
 *   but for one steps the cycle by hand, letting the waits pass at once.
 * </p>
 */
public class RenewalCheck
  implements AutoCloseable
{
  private static final String PASSPHRASE="changeit";
  private static final int MAX_STEPS=30;

  private final File dir;
  private final TestCa ca;
  private AcmeCertManager manager;
  private AcmeKeyManagerWrapper keyManager;

  private RenewalCheck(String name)
    throws Exception
  {
    dir=new File("out",name);
    Files.createDirectories(dir.toPath());
    ca=new TestCa(d -> challengeCertificate(d));
  }

  @Override
  public void close()
  {
    manager.stop();
    ca.close();
  }

  /**
   * <p>How a renewal ends when a step fails once, and the provider is well
   *   from then on: the attempts that failed, and the orders and certificates
   *   it took.
   * </p>
   *
   * @param step A step of TestCa, or "validation" for a challenge that is
   *   answered wrongly, or "import" for a certificate that cannot be stored
   */
  public static String failureAt(String step)
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("failure-"+step))
    {
      check.boot("a.test","b.test");
      if (step.equals("import"))
      {
        AcmeCheck.set
          (check.manager
          ,"certChainResource"
          ,new FailsOnce(check.resource("a.test.chain.crt"))
          );
      }
      else if (step.equals("validation"))
      { check.wrongAnswers=1;
      }
      else
      { check.ca.fail(step,1);
      }

      int failures=0;
      for (int i=0;i<MAX_STEPS && !check.isOperational();i++)
      {
        check.step();
        failures=Math.max(failures,check.state().getFailureCount());
        check.passTime();
      }
      return "failed="+failures+" "+check.outcome();
    }
  }

  /**
   * <p>How a renewal ends when the certificate cannot be had, and then neither
   *   can the order that holds it.
   * </p>
   */
  public static String finishedOrderOutOfReach()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("finishedOrder"))
    {
      check.boot("a.test");
      check.ca.fail("certificate",1);
      for (int i=0;i<MAX_STEPS && check.state().getFailureCount()==0;i++)
      {
        check.step();
        check.passTime();
      }
      check.ca.fail("poll",1);
      check.step();
      return "failed="+check.state().getFailureCount()+" "+check.finish();
    }
  }

  /**
   * <p>The waits after 1 to 13 failures in a row, in minutes
   * </p>
   */
  public static String backOffMinutes()
  {
    StringBuilder ret=new StringBuilder();
    for (int i=1;i<=13;i++)
    { ret.append(AcmeProcessState.backOffMillis(i)/60000).append(" ");
    }
    return ret.toString().trim();
  }

  /**
   * <p>The seconds to the next attempt after a refusal with a Retry-After.
   * </p>
   */
  public static long secondsAfterRefusal(String retryAfter)
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("refusal-"+retryAfter))
    {
      check.ca.problem="rateLimited";
      check.ca.problemStatus=429;
      check.ca.retryAfter=retryAfter;
      check.ca.fail("order",1);
      check.boot("a.test");
      check.step();
      return Math.round
        ((check.state().getNextAttemptTime().getTime()
          -System.currentTimeMillis()
         )/1000d
        );
    }
  }

  /**
   * <p>The requests a restarted manager makes while the back-off lasts, and how
   *   the renewal ends once it is over.
   * </p>
   */
  public static String restartInBackOff()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("restart"))
    {
      check.ca.fail("order",2);
      check.boot("a.test");
      check.step();
      check.passTime();
      check.step();
      int before=check.ca.count();
      check.boot("a.test");
      for (int i=0;i<5;i++)
      { check.step();
      }
      return "failed="+check.state().getFailureCount()
        +" requests="+(check.ca.count()-before)
        +" "+check.finish();
    }
  }

  /**
   * <p>How a first start goes with no provider to reach, and how the renewal
   *   ends once there is one.
   * </p>
   */
  public static String startOffline()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("offline"))
    {
      check.provider=URI.create("http://127.0.0.1:1/directory");
      check.boot("a.test");
      String served
        =check.keyManager.getCertificateChain("https")[0]
          .getSubjectX500Principal().getName();
      check.step();
      int failures=check.state().getFailureCount();
      check.manager.setProviderURI(check.ca.directory());
      return "served="+served+" failed="+failures+" "+check.finish();
    }
  }

  /**
   * <p>The requests a start makes to the provider
   * </p>
   */
  public static int requestsAtStart()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("start"))
    {
      check.boot("a.test");
      return check.ca.count();
    }
  }

  /**
   * <p>How a renewal ends when the account's key was lost since the last one.
   * </p>
   */
  public static String lostAccountKey()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("lostAccountKey"))
    {
      // To be renewed by the next start
      check.ca.daysBefore=70;
      check.ca.daysAfter=20;
      check.boot("a.test");
      check.finish();
      check.ca.daysBefore=0;
      check.ca.daysAfter=90;
      Files.delete(new File(check.dir,"account.jks").toPath());
      check.boot("a.test");
      return check.finish();
    }
  }

  /**
   * <p>How a renewal ends when the order it left is not known to the provider.
   * </p>
   */
  public static String lostOrder()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("lostOrder"))
    {
      check.boot("a.test");
      check.state().setOrderLoc
        (new URL(check.ca.directory().resolve("/poll/99").toString()));
      return check.finish()+" failed="+check.state().getFailureCount();
    }
  }

  /**
   * <p>How an order goes that stays pending: whether it is polled still before
   *   the limit, the failures after it, and how the renewal ends once the
   *   provider moves on.
   * </p>
   */
  public static String stuckOrder()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("stuck"))
    {
      check.ca.stuck=true;
      check.boot("a.test");
      for (int i=0;i<5;i++)
      {
        check.step();
        check.passTime();
      }
      String ret="failed="+check.state().getFailureCount();
      AcmeCheck.set
        (check.manager
        ,"attemptStartTime"
        ,System.currentTimeMillis()-11*60000
        );
      check.step();
      ret+=" then="+check.state().getFailureCount();
      check.ca.stuck=false;
      return ret+" "+check.finish();
    }
  }

  /**
   * <p>How a renewal ends when the provider gives a time to poll again.
   * </p>
   */
  public static String polledLater()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("polledLater"))
    {
      check.ca.pollRetryAfter="60";
      check.boot("a.test");
      check.step();
      check.step();
      long wait
        =check.state().getNextOrderPollTime().getTime()
          -System.currentTimeMillis();
      return "waits="+(wait>50000)+" "+check.finish()
        +" failed="+check.state().getFailureCount();
    }
  }

  /**
   * <p>How a renewal ends when it is run by the poller, started twice, and
   *   the requests that follow a stop.
   * </p>
   */
  public static String polled()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("polled"))
    {
      check.boot("a.test");
      check.manager.setPollIntervalSeconds(1);
      AcmeCheck.set(check.manager,"orderPollIntervalSeconds",0);
      check.manager.socketReady();
      check.manager.socketReady();
      for (int i=0;i<200 && !check.isOperational();i++)
      { Thread.sleep(100);
      }
      String ret=check.outcome();
      check.manager.stop();
      // Would order again if the poller still ran
      check.state().setStatus(AcmeProcessStatus.CertRenewalRequired);
      Files.delete(new File(check.dir,"https.jks").toPath());
      int before=check.ca.count();
      Thread.sleep(2500);
      return ret+" requests="+(check.ca.count()-before);
    }
  }

  /**
   * <p>How a start goes with a state file of the given content, and how the
   *   renewal ends.
   * </p>
   */
  public static String startWithState(String content)
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("state-"+content.length()))
    {
      Files.write
        (new File(check.dir,"acmeProcessState.json").toPath()
        ,content.getBytes(StandardCharsets.UTF_8)
        );
      check.boot("a.test");
      return "failed="+check.state().getFailureCount()+" "+check.finish();
    }
  }

  /**
   * <p>Whether a certificate this many days old, with this many days to go, is
   *   due for renewal at a start.
   * </p>
   */
  public static boolean isDue(int daysOld,int daysToGo)
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("window-"+daysOld+"-"+daysToGo))
    {
      check.ca.daysBefore=daysOld;
      check.ca.daysAfter=daysToGo;
      check.boot("a.test");
      check.finish();
      check.boot("a.test");
      return !check.isOperational();
    }
  }

  /**
   * <p>How a start ends with a certificate for a.test in place, for the
   *   domains given, separated by a space.
   * </p>
   */
  public static String domainsChanged(String domains)
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("domains-"+domains.length()))
    {
      check.boot("a.test");
      check.finish();
      check.boot(domains.split(" "));
      return check.finish()+" names="
        +check.keyManager.getCertificateChain("https")[0]
          .getSubjectAlternativeNames().size();
    }
  }

  /**
   * <p>How a renewal ends when a domain is added while an order is pending.
   * </p>
   */
  public static String domainAddedToOrder()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("domainAddedToOrder"))
    {
      check.ca.stuck=true;
      check.boot("a.test");
      check.step();
      check.ca.stuck=false;
      check.boot("a.test","b.test");
      return check.finish();
    }
  }

  /**
   * <p>The certificates issued to a manager that is set to renew for testing,
   *   over many polls, and over those of a second start.
   * </p>
   */
  public static String testingRenewal()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("testing"))
    {
      String ret="";
      for (int start=0;start<2;start++)
      {
        check.boot("a.test");
        check.manager.setTestingAlwaysRenew(true);
        for (int i=0;i<MAX_STEPS;i++)
        {
          check.step();
          check.passTime();
        }
        ret+=check.ca.issued()+" ";
      }
      return ret.trim();
    }
  }

  /**
   * <p>Whether a renewal whose keystore cannot be written leaves the keystore
   *   as it was, and the next one succeeds and keeps the file's permissions.
   * </p>
   */
  public static String keystoreNotWritten()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("notWritten"))
    {
      check.boot("a.test");
      Path file=new File(check.dir,"https.jks").toPath();
      boolean posix
        =Files.getFileStore(file).supportsFileAttributeView("posix");
      if (posix)
      {
        Files.setPosixFilePermissions
          (file,PosixFilePermissions.fromString("rw-r-----"));
      }
      byte[] before=Files.readAllBytes(file);

      // In the way of the new content
      Path blocked=new File(check.dir,"https.jks.new").toPath();
      Files.createDirectories(blocked.resolve("x"));
      for (int i=0;i<MAX_STEPS && check.state().getFailureCount()==0;i++)
      {
        check.step();
        check.passTime();
      }
      String ret
        ="failed="+check.state().getFailureCount()
          +" kept="+Arrays.equals(before,Files.readAllBytes(file));

      Files.delete(blocked.resolve("x"));
      Files.delete(blocked);
      ret+=" "+check.finish();
      return ret+" permissions="
        +(!posix
          || PosixFilePermissions.toString(Files.getPosixFilePermissions(file))
              .equals("rw-r-----")
         );
    }
  }

  /**
   * <p>Whether a renewal under an overlay writes the overlay's file, and leaves
   *   the base's as it was.
   * </p>
   */
  public static String underOverlay()
    throws Exception
  {
    try (RenewalCheck check=new RenewalCheck("overlay"))
    {
      File base=new File(check.dir,"base");
      File overlay=new File(check.dir,"overlay");
      Files.createDirectories(base.toPath());
      Files.createDirectories(overlay.toPath());
      check.boot("a.test");
      Path baseFile=new File(base,"https.jks").toPath();
      Files.move(new File(check.dir,"https.jks").toPath(),baseFile);
      byte[] before=Files.readAllBytes(baseFile);

      check.root
        =new OverlayResource
          (overlay.toURI()
          ,Resolver.getInstance().resolve(overlay.toURI())
          ,Resolver.getInstance().resolve(base.toURI())
          );
      check.boot("a.test");
      return check.finish()
        +" base="+Arrays.equals(before,Files.readAllBytes(baseFile))
        +" overlay="+new File(overlay,"https.jks").exists();
    }
  }

  private Resource root;
  private URI provider;
  private int wrongAnswers;

  /**
   * Start a manager on the directory, as the server does
   */
  private void boot(String ... domains)
    throws Exception
  {
    if (manager!=null)
    { manager.stop();
    }
    manager=new AcmeCertManager();
    manager.setDomain(domains);
    manager.setProviderURI(provider!=null?provider:ca.directory());
    manager.setKeystoreInfo(resource("https.jks"),PASSPHRASE,"https");
    manager.start();
    manager.refreshKeystore();

    KeyStore ks=KeyStore.getInstance("JKS");
    try (InputStream in=resource("https.jks").getInputStream())
    { ks.load(in,PASSPHRASE.toCharArray());
    }
    KeyManagerFactory factory=KeyManagerFactory.getInstance("SunX509");
    factory.init(ks,PASSPHRASE.toCharArray());
    keyManager
      =(AcmeKeyManagerWrapper) manager.decorateKeyManager
        (factory.getKeyManagers()[0]);
  }

  private void step()
    throws Exception
  { AcmeCheck.call(manager,"update",new Class<?>[0]);
  }

  /**
   * Let the time of the next poll and that of the next attempt come
   */
  private void passTime()
    throws Exception
  {
    Date now=new Date(System.currentTimeMillis()-1000);
    if (state().getNextOrderPollTime()!=null)
    { state().setNextOrderPollTime(now);
    }
    if (state().getNextAttemptTime()!=null)
    { state().setNextAttemptTime(now);
    }
  }

  private String finish()
    throws Exception
  {
    for (int i=0;i<MAX_STEPS && !isOperational();i++)
    {
      passTime();
      step();
    }
    return outcome();
  }

  /**
   * Whether the certificate served is the provider's, with nothing left of the
   *   back-off or the order, and what it took
   */
  private String outcome()
    throws Exception
  {
    X509Certificate cert=keyManager.getCertificateChain("https")[0];
    return "installed="
      +(isOperational()
        && state().getFailureCount()==0
        && state().getNextAttemptTime()==null
        && state().getOrderLoc()==null
        && cert.getIssuerX500Principal()
          .equals(ca.root().getSubjectX500Principal())
       )
      +" orders="+ca.count("order")+" issued="+ca.issued();
  }

  private boolean isOperational()
    throws Exception
  { return state().getStatus()==AcmeProcessStatus.CertOperational;
  }

  private AcmeProcessState state()
    throws Exception
  { return (AcmeProcessState) AcmeCheck.get(manager,"processState");
  }

  private X509Certificate challengeCertificate(String domain)
  {
    if (wrongAnswers>0)
    {
      wrongAnswers--;
      return null;
    }
    X509Certificate[] chain=keyManager.getCertificateChain("_ACME_RSA_"+domain);
    return chain!=null?chain[0]:null;
  }

  private Resource resource(String name)
    throws Exception
  {
    return root!=null
      ?root.resolve(spiralcraft.util.Path.create(name))
      :Resolver.getInstance().resolve(new File(dir,name).toURI());
  }

  /**
   * A resource that cannot be written the first time
   */
  private static class FailsOnce
    extends ResourceWrapper
  {
    private final Resource delegate;
    private boolean failed;

    FailsOnce(Resource delegate)
    { this.delegate=delegate;
    }

    @Override
    protected Resource getDelegate()
    { return delegate;
    }

    @Override
    public boolean isContextual()
    { return delegate.isContextual();
    }

    @Override
    public OutputStream getOutputStream()
      throws IOException
    {
      if (!failed)
      {
        failed=true;
        throw new IOException("made to fail");
      }
      return super.getOutputStream();
    }
  }
}
