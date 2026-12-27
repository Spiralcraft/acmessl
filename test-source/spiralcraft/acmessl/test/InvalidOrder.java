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

import java.net.URL;
import java.util.Arrays;
import java.util.List;

import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.exception.AcmeLazyLoadingException;
import org.shredzone.acme4j.toolbox.JSON;

/**
 * <p>An order for two domains that the provider made invalid, the first
 *   domain for a failed challenge and the second still pending, as if it had
 *   just been retrieved.
 * </p>
 */
class InvalidOrder
  extends Order
{
  private static final long serialVersionUID=1;

  private final boolean unreachable;

  /**
   * @param unreachable Whether retrieving the authorizations fails
   */
  InvalidOrder(Login login,URL location,boolean unreachable)
  {
    super(login,location);
    this.unreachable=unreachable;
    setJSON(JSON.parse("{\"status\":\"invalid\"}"));
  }

  @Override
  public void update()
  {
  }

  @Override
  public List<Authorization> getAuthorizations()
  {
    if (unreachable)
    {
      throw new AcmeLazyLoadingException
        (Authorization.class,getLocation(),new AcmeException("unreachable"));
    }
    return Arrays.<Authorization>asList
      (new Retrieved
        (getLogin()
        ,getLocation()
        ,"{\"status\":\"invalid\""
          +",\"identifier\":{\"type\":\"dns\",\"value\":\"a.test\"}"
          +",\"challenges\":[{\"type\":\"tls-alpn-01\""
          +",\"url\":\"https://ca.test/chall/1\",\"token\":\"t1\""
          +",\"status\":\"invalid\""
          +",\"error\":{\"type\":\"urn:ietf:params:acme:error:tls\""
          +",\"detail\":\"remote error: tls: handshake failure\""
          +",\"subproblems\":[{\"type\":\"urn:ietf:params:acme:error:caa\""
          +",\"detail\":\"CAA record\"}]}}]}"
        )
      ,new Retrieved
        (getLogin()
        ,getLocation()
        ,"{\"status\":\"pending\""
          +",\"identifier\":{\"type\":\"dns\",\"value\":\"b.test\"}"
          +",\"challenges\":[{\"type\":\"tls-alpn-01\""
          +",\"url\":\"https://ca.test/chall/2\",\"token\":\"t2\""
          +",\"status\":\"pending\"}]}"
        )
      );
  }

  private static class Retrieved
    extends Authorization
  {
    private static final long serialVersionUID=1;

    Retrieved(Login login,URL location,String json)
    {
      super(login,location);
      setJSON(JSON.parse(json));
    }
  }
}
