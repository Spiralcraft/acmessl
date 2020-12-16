package spiralcraft.acmessl;

import java.net.Socket;
import java.security.KeyPair;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedKeyManager;

import org.shredzone.acme4j.Identifier;

import spiralcraft.log.ClassLog;

public class AcmeKeyManagerWrapper
  extends X509ExtendedKeyManager
{
  private static final ClassLog log
    =ClassLog.getInstance(AcmeKeyManagerWrapper.class);
    
  private final X509ExtendedKeyManager delegate;

  private Identifier alpn01Identifier;
  private KeyPair alpn01KeyPair;
  private X509Certificate alpn01Cert;
  
  public AcmeKeyManagerWrapper(X509ExtendedKeyManager delegate)
  { 
    this.delegate=delegate;
  }
  
  public void addAlpn01Entry(Identifier identifier,KeyPair kp,X509Certificate cert)
  {
    this.alpn01Identifier=identifier;
    this.alpn01KeyPair=kp;
    this.alpn01Cert=cert;
    log.fine("ALPN01 identifier is "+identifier);
  }

  @Override    
  public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine)
  {
    log.info("SSLEngine.handshakeSession: "+engine.getHandshakeSession());
    if( engine.getHandshakeSession() instanceof ExtendedSSLSession )
    {
      List<SNIServerName> sni = ((ExtendedSSLSession)engine.getHandshakeSession()).getRequestedServerNames();
      for (SNIServerName sn:sni)
      { log.fine("Requested server "+sn);
      }
                  // select the proper certificate alias based on SNI here
    }
    return delegate.chooseEngineServerAlias(keyType, issuers, engine);
  }

  @Override
  public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine)
  { 
    log.fine(".");
    return delegate.chooseEngineClientAlias(keyTypes, issuers, engine);
  }

  @Override
  public String[] getClientAliases(
    String keyType,
    Principal[] issuers)
  { 
    log.fine(".");
    return delegate.getClientAliases(keyType, issuers);
  }

  @Override
  public String chooseClientAlias(
    String[] keyType,
    Principal[] issuers,
    Socket socket)
  { 
    log.fine(".");
    return delegate.chooseClientAlias(keyType, issuers, socket);
  }

  @Override
  public String[] getServerAliases(
    String keyType,
    Principal[] issuers)
  { 
    log.fine(".");
    return delegate.getServerAliases(keyType, issuers);
  }

  @Override
  public String chooseServerAlias(
    String keyType,
    Principal[] issuers,
    Socket socket)
  { 
    SSLSession session=((SSLSocket) socket).getHandshakeSession();
    log.info("SSLSocket.handshakeSession: "+session);
    if( session instanceof ExtendedSSLSession )
    {
      List<SNIServerName> sni = ((ExtendedSSLSession) session).getRequestedServerNames();
      for (SNIServerName sn:sni)
      { log.fine("Requested server "+sn);
      }
      
      log.fine(((ExtendedSSLSession) session).getProtocol());
      
                  // select the proper certificate alias based on SNI here
    }    
    String sa=delegate.chooseServerAlias(keyType, issuers, socket);
    log.fine("serverAlias: ["+sa+"] for "+keyType);
    return sa;
  }

  @Override
  public X509Certificate[] getCertificateChain(
    String alias)
  { 
    log.fine(".");
    return delegate.getCertificateChain(alias);
  }

  @Override
  public PrivateKey getPrivateKey(
    String alias)
  { 
    log.fine(".");
    return delegate.getPrivateKey(alias);
  }
  

}
